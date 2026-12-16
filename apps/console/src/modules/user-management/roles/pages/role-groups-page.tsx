import { TableRowActions } from '#/components/table-row-actions'
import { DataTable } from '@unrealshadow/ui-kit/components/data-table'
import { Alert, AlertDescription, AlertTitle } from '@unrealshadow/ui-kit/components/alert'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { Link, useNavigate } from '@tanstack/react-router'
import { ChevronLeft, ChevronRight, RotateCcw, Search, TriangleAlert } from 'lucide-react'
import { useCallback, useMemo, type ReactNode } from 'react'
import { useIntl } from 'react-intl'

import { AsyncState } from '#/components/async-state'
import { ErrorDetails } from '#/components/error-details'
import { RequestCorrelation } from '#/components/request-correlation'
import { StepUpPanel } from '#/components/step-up-panel'
import {
  ConsoleRoleGroupsDocument,
  type ConsoleRoleGroupsQuery,
  type ConsoleRoleGroupsQueryVariables,
} from '#/generated/graphql'
import { formatDateTime } from '#/lib/format'
import {
  failureDescriptionKey,
  failureTitleKey,
} from '#/lib/graphql/presentation'
import {
  useLocale,
  useTranslator,
  type Locale,
  type MessageValues,
} from '#/lib/i18n'
import { useUrlFilters } from '#/lib/use-url-filters'
import { useWorkspace } from '#/lib/workspace'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import {
  GroupKindChip,
  GroupStatusChip,
} from '#/modules/user-management/groups/components/group-status'
import { resolveLocalizedText } from '#/lib/localized-metadata'
import {
  sameVariable,
  useConsoleQuery,
} from '#/lib/graphql/use-console-query'
import { cursorPage } from '#/lib/cursor-page'
import { rbacScope } from '#/lib/rbac-scope'
import { RbacAccessRestricted } from '#/components/role-access'
import {
  DEFAULT_ROLE_GROUPS_FILTER,
  roleGroupsAppliedFilters,
  roleGroupsFormSearch,
  roleGroupsFormState,
  roleGroupsSearchKey,
  type RoleGroupsFilterState,
  type RoleGroupsSearch,
} from '#/modules/user-management/roles/lib/role-groups-search'
import enUS from '#/modules/user-management/roles/locales/en-US'
import zhCN from '#/modules/user-management/roles/locales/zh-CN'
import {
  UserSelectField,
  UserTextField,
} from '#/components/form-fields'

const PAGE_SIZE = 5

type RoleGroupsMessageKey = keyof typeof enUS
type RoleGroupsConnection = NonNullable<
  ConsoleRoleGroupsQuery['role']
>['groups']

const roleGroupsMessages: Record<
  Locale,
  Record<RoleGroupsMessageKey, string>
> = {
  'en-US': enUS,
  'zh-CN': zhCN,
}

/**
 * The console shell owns locale selection and persistence. This view keeps its
 * own typed catalog so it can be reviewed before the parent merges the module
 * keys into the shared message registry.
 */
function useRoleGroupsTranslator() {
  const intl = useIntl()
  const { locale } = useLocale()
  return useCallback(
    (key: RoleGroupsMessageKey, values: MessageValues = {}) =>
      intl.formatMessage(
        { id: key, defaultMessage: roleGroupsMessages[locale][key] },
        values,
      ),
    [intl, locale],
  )
}

function roleGroupsHasFilters(state: RoleGroupsFilterState): boolean {
  return Boolean(state.query.trim()) || state.kind !== 'any'
}

function roleGroupsQueryFilter(
  state: RoleGroupsFilterState,
): NonNullable<ConsoleRoleGroupsQueryVariables['filter']> {
  const filter: NonNullable<ConsoleRoleGroupsQueryVariables['filter']> = {
    enabled: true,
  }
  const query = state.query.trim()
  if (query) filter.query = query
  if (state.kind === 'builtin') filter.builtIn = true
  if (state.kind === 'custom') filter.builtIn = false
  return filter
}

export function RoleGroupsPage({
  roleId,
  search,
}: {
  roleId: string
  search: RoleGroupsSearch
}) {
  const t = useTranslator()
  const tr = useRoleGroupsTranslator()
  const navigate = useNavigate()
  const workspace = useWorkspace()
  const scope = useMemo(
    () => rbacScope(workspace.data?.effectivePermissions),
    [workspace.data?.effectivePermissions],
  )
  const canRead = scope.rolesRead && scope.groupsRead && scope.groupRolesRead
  // The URL always mirrors the filter form; queries use the applied filters.
  const draft = roleGroupsFormState(search)
  const { after, before } = search
  const { applied, go } = useUrlFilters<RoleGroupsSearch, RoleGroupsFilterState>(
    {
      search,
      keyOf: roleGroupsSearchKey,
      appliedOf: roleGroupsAppliedFilters,
      navigate: (next, { replace }) =>
        void navigate({
          to: '/roles/$roleId/groups',
          params: { roleId },
          search: next,
          replace,
        }),
    },
  )
  const changeForm = (next: RoleGroupsFilterState) =>
    go({ ...search, ...roleGroupsFormSearch(next) }, { replace: true })

  const variables = useMemo<ConsoleRoleGroupsQueryVariables | null>(
    () =>
      canRead
        ? {
            roleId,
            filter: roleGroupsQueryFilter(applied),
            orderBy: applied.order,
            ...cursorPage(PAGE_SIZE, after, before),
          }
        : null,
    [after, applied, before, canRead, roleId],
  )
  const groups = useConsoleQuery<
    ConsoleRoleGroupsQuery,
    ConsoleRoleGroupsQueryVariables
  >(
    ConsoleRoleGroupsDocument,
    variables,
    Boolean(variables),
    'missing_role_groups',
    { keepPreviousData: sameVariable('roleId') },
  )

  function applyFilters() {
    const filters = roleGroupsAppliedFilters(search)
    // Applying the filters already in effect on the first page reloads them.
    if (
      !after &&
      !before &&
      JSON.stringify(filters) === JSON.stringify(applied)
    ) {
      void groups.refresh()
    }
    go(
      {
        ...search,
        ...roleGroupsFormSearch(filters),
        after: undefined,
        before: undefined,
      },
      { apply: filters },
    )
  }

  function resetFilters() {
    go({}, { apply: DEFAULT_ROLE_GROUPS_FILTER })
  }

  function goNext(cursor: string | null) {
    if (!cursor) return
    go({ ...search, after: cursor, before: undefined })
  }

  function goPrevious(cursor: string | null) {
    if (!cursor) return
    go({ ...search, before: cursor, after: undefined })
  }

  if (!canRead) {
    const missingRolesRead = !scope.rolesRead
    const missingGroupsRead = !scope.groupsRead
    return (
      <ConsoleWorkspaceGate>
        <RbacAccessRestricted
          title={
            missingRolesRead
              ? 'rolesNoReadTitle'
              : missingGroupsRead
                ? 'groupsNoReadTitle'
                : 'groupRolesNoReadTitle'
          }
          description={
            missingRolesRead
              ? 'rolesNoReadDescription'
              : missingGroupsRead
                ? 'groupsNoReadDescription'
                : 'groupRolesNoReadDescription'
          }

          onBack={() => void navigate({ to: '/roles' })}
          backLabel="backToRoles"
        />
      </ConsoleWorkspaceGate>
    )
  }

  if (groups.status === 'error') {
    if (groups.stepUp) {
      return (
        <ConsoleWorkspaceGate>
          <StepUpPanel
            stepUp={groups.stepUp}
            hideDetails
            description={tr('roleGroupsStepUpDescription')}
            note={tr('roleGroupsStepUpNote')}
          />
        </ConsoleWorkspaceGate>
      )
    }
    return (
      <ConsoleWorkspaceGate>
        <AsyncState
          kind={
            groups.forbidden
              ? 'forbidden'
              : groups.unauthorized
                ? 'unauthorized'
                : 'error'
          }
          title={t(failureTitleKey(groups.failure, groups.forbidden))}
          description={t(
            failureDescriptionKey(groups.failure, groups.forbidden),
          )}
          requestId={groups.requestId}
          traceId={groups.traceId}
          issues={groups.errors}
          onRetry={() => void groups.refresh()}
        />
      </ConsoleWorkspaceGate>
    )
  }

  if (groups.status !== 'ready' || !groups.data) {
    return (
      <ConsoleWorkspaceGate>
        <AsyncState kind="loading" title={tr('roleGroupsLoading')} />
      </ConsoleWorkspaceGate>
    )
  }

  const role = groups.data.role
  if (!role) {
    return (
      <ConsoleWorkspaceGate>
        <AsyncState
          kind="notFound"
          title={tr('roleGroupsNotFoundTitle')}
          description={tr('roleGroupsNotFoundDescription')}
        />
      </ConsoleWorkspaceGate>
    )
  }

  const connection = role.groups
  const edges = connection.edges
  const filtered = roleGroupsHasFilters(applied)

  return (
    <ConsoleWorkspaceGate>
      <div className="space-y-4">
        {groups.stepUp ? (
          <StepUpPanel
            stepUp={groups.stepUp}
            hideDetails
            description={tr('roleGroupsStepUpDescription')}
            note={tr('roleGroupsStepUpNote')}
          />
        ) : null}

        <section className="space-y-4">
          <header className="py-2">
            <h2 className="text-base font-semibold">
              {tr('roleGroupsListTitle')}
            </h2>
            <p className="mt-1 text-sm text-muted-foreground">
              {tr('roleGroupsListDescription')}
            </p>
          </header>
          <div className="p-0">
            <form
              aria-label={tr('roleGroupsFiltersLabel')}
              onSubmit={(event) => {
                event.preventDefault()
                applyFilters()
              }}
              className="flex flex-col gap-3 py-2 lg:flex-row lg:items-end"
            >
              <div className="min-w-0 flex-1">
                <UserTextField
                  name="role-groups-query"
                  label={tr('roleGroupsSearchLabel')}
                  value={draft.query}
                  onChange={(value) => changeForm({ ...draft, query: value })}
                  placeholder={tr('roleGroupsSearchPlaceholder')}
                  maxLength={255}
                />
              </div>
              <div className="sm:w-44">
                <UserSelectField
                  name="role-groups-kind"
                  label={tr('roleGroupsKindLabel')}
                  value={draft.kind}
                  onChange={(value) => {
                    if (
                      value === 'any' ||
                      value === 'builtin' ||
                      value === 'custom'
                    ) {
                      changeForm({ ...draft, kind: value })
                    }
                  }}
                  options={[
                    { id: 'any', label: tr('roleGroupsKindAny') },
                    { id: 'builtin', label: tr('roleGroupsKindBuiltIn') },
                    { id: 'custom', label: tr('roleGroupsKindCustom') },
                  ]}
                />
              </div>
              <div className="sm:w-48">
                <UserSelectField
                  name="role-groups-order"
                  label={tr('roleGroupsOrderLabel')}
                  value={draft.order}
                  onChange={(value) => {
                    if (
                      value === 'CREATED_AT_ASC' ||
                      value === 'CREATED_AT_DESC'
                    ) {
                      changeForm({ ...draft, order: value })
                    }
                  }}
                  options={[
                    {
                      id: 'CREATED_AT_DESC',
                      label: tr('roleGroupsOrderCreatedDesc'),
                    },
                    {
                      id: 'CREATED_AT_ASC',
                      label: tr('roleGroupsOrderCreatedAsc'),
                    },
                  ]}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button type="submit">
                  <Search className="size-4" aria-hidden="true" />
                  {tr('roleGroupsApplyFilters')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  onClick={resetFilters}
                >
                  <RotateCcw className="size-4" aria-hidden="true" />
                  {tr('roleGroupsResetFilters')}
                </Button>
              </div>
            </form>

            {groups.partial ? (
              <div className="p-3">
                <Alert variant="default" className="text-warning">
                  <TriangleAlert aria-hidden="true" />
                  <AlertTitle>{tr('roleGroupsPartialTitle')}</AlertTitle>
                  <AlertDescription>
                    {tr('roleGroupsPartialDescription')}
                  </AlertDescription>
                  <RequestCorrelation
                    requestId={groups.requestId}
                    traceId={groups.traceId}
                  />
                  <ErrorDetails issues={groups.errors} />
                </Alert>
              </div>
            ) : null}

            <RoleGroupsTable
              edges={edges}
              loading={groups.refreshing}
              emptyState={
                filtered ? (
                  <AsyncState
                    kind="empty"
                    compact
                    title={tr('roleGroupsNoResultsTitle')}
                    description={tr('roleGroupsNoResultsDescription')}
                    action={
                      <Button variant="outline" onClick={resetFilters}>
                        {tr('roleGroupsClearFilters')}
                      </Button>
                    }
                  />
                ) : (
                  <AsyncState
                    kind="empty"
                    compact
                    title={tr('roleGroupsEmptyTitle')}
                    description={tr('roleGroupsEmptyDescription')}
                  />
                )
              }
            />
          </div>
          <footer className="border-t border-border pt-4">
            <RoleGroupsPagination
              connection={connection}
              disabled={groups.refreshing}
              onNext={goNext}
              onPrevious={goPrevious}
            />
          </footer>
        </section>
      </div>
    </ConsoleWorkspaceGate>
  )
}

function RoleGroupsTable({
  edges,
  loading,
  emptyState,
}: {
  edges: RoleGroupsConnection['edges']
  loading: boolean
  emptyState: ReactNode
}) {
  const navigate = useNavigate()
  const t = useTranslator()
  const tr = useRoleGroupsTranslator()
  const { locale, timeZone } = useLocale()
  return (
    <DataTable
      label={tr('roleGroupsTableLabel')}
      loading={loading}
      loadingLabel={t('tableLoading')}
      minWidth={760}
      columns={[
        {
          id: 'roleGroupsColumnGroup',
          label: tr('roleGroupsColumnGroup'),
          primary: true,
        },
        {
          id: 'roleGroupsColumnKind',
          label: tr('roleGroupsColumnKind'),
          primary: false,
        },
        {
          id: 'roleGroupsColumnStatus',
          label: tr('roleGroupsColumnStatus'),
          primary: false,
        },
        {
          id: 'roleGroupsColumnUpdated',
          label: tr('roleGroupsColumnUpdated'),
          primary: false,
        },
        {
          id: 'roleGroupsColumnActions',
          label: tr('roleGroupsColumnActions'),
          primary: false,
        },
      ]}
    >
      <DataTable.Body emptyState={ emptyState}>
        {edges.map(({ node }) => {
          const name =
            resolveLocalizedText(node.names, locale) ?? node.name ?? node.id
          const description =
            resolveLocalizedText(node.descriptions, locale) ?? node.description
          return (
            <DataTable.Row key={node.id}>
              <DataTable.Cell>
                <div className="min-w-52">
                  <Link
                    to="/groups/$groupId"
                    params={{ groupId: node.id }}
                    className="font-medium text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring link-underline"
                  >
                    {name}
                  </Link>
                  {description ? (
                    <p className="mt-1 max-w-md text-xs leading-5 text-muted-foreground">
                      {description}
                    </p>
                  ) : null}
                </div>
              </DataTable.Cell>
              <DataTable.Cell>
                <GroupKindChip builtIn={node.builtIn} />
              </DataTable.Cell>
              <DataTable.Cell>
                <GroupStatusChip enabled={node.enabled} />
              </DataTable.Cell>
              <DataTable.Cell>
                <span className="whitespace-nowrap text-sm">
                  {formatDateTime(node.updatedAt, locale, timeZone)}
                </span>
              </DataTable.Cell>
              <DataTable.Cell>
                <TableRowActions
                  subject={name}
                  actions={[
                    {
                      id: 'view',
                      label: t('tableActionViewGroup'),
                      section: 'open',
                      onAction: () => {
                        void navigate({
                          to: '/groups/$groupId',
                          params: { groupId: node.id },
                        })
                      },
                    },
                  ]}
                />
              </DataTable.Cell>
            </DataTable.Row>
          )
        })}
      </DataTable.Body>
    </DataTable>
  )
}

function RoleGroupsPagination({
  connection,
  disabled,
  onNext,
  onPrevious,
}: {
  connection: RoleGroupsConnection
  disabled: boolean
  onNext: (cursor: string | null) => void
  onPrevious: (cursor: string | null) => void
}) {
  const tr = useRoleGroupsTranslator()
  const { pageInfo } = connection
  return (
    <nav
      data-slot="pagination"
      aria-label={tr('roleGroupsPaginationLabel')}
      className="mx-auto flex w-full flex-wrap items-center justify-center gap-2 text-sm"
    >
      <span className="text-muted-foreground">
        {tr('roleGroupsPageSummary', { count: connection.edges.length })}
      </span>
      <div data-slot="pagination-content" className="flex items-center gap-1">
        <Button
          variant="ghost"
          size="sm"
          disabled={disabled || !pageInfo.hasPreviousPage || !pageInfo.startCursor}
          onClick={() => onPrevious(pageInfo.startCursor)}
        >
          <ChevronLeft aria-hidden="true" />
          {tr('roleGroupsPreviousPage')}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          disabled={disabled || !pageInfo.hasNextPage || !pageInfo.endCursor}
          onClick={() => onNext(pageInfo.endCursor)}
        >
          {tr('roleGroupsNextPage')}
          <ChevronRight aria-hidden="true" />
        </Button>
      </div>
    </nav>
  )
}
