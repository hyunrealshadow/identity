import { ConsoleSetGroupEnabledDocument } from '#/generated/graphql'
import { ConsoleDeleteGroupDocument } from '#/generated/graphql'
import { TableRowActions, copyIdAction } from '#/components/table-row-actions'
import { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { flash } from '#/lib/flash'
import {
  GroupDeleteDialog,
  GroupStateDialog,
} from '#/modules/user-management/groups/components/group-lifecycle-dialogs'
import { CursorPagination } from '#/components/cursor-pagination'
import { useCursorPagination } from '#/lib/use-cursor-pagination'
import { useUrlFilters } from '#/lib/use-url-filters'
import {
  CollectionToolbar,
  ResourceTable,
  type ResourceTableControls,
} from '#/components/resource-table'
import {
  Alert,
  AlertDescription,
  AlertTitle,
} from '@unrealshadow/ui-kit/components/alert'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { Skeleton } from '@unrealshadow/ui-kit/components/skeleton'
import { Link, useNavigate } from '@tanstack/react-router'
import { Plus, TriangleAlert } from 'lucide-react'
import { useMemo, useState } from 'react'

import { AsyncState } from '#/components/async-state'
import { ErrorDetails } from '#/components/error-details'
import { PageHeader } from '#/components/page-header'
import { RequestCorrelation } from '#/components/request-correlation'
import { StepUpPanel } from '#/components/step-up-panel'
import {
  ConsoleGroupsDocument,
  type ConsoleGroupsQuery,
  type ConsoleGroupsQueryVariables,
} from '#/generated/graphql'
import {
  failureDescriptionKey,
  failureTitleKey,
} from '#/lib/graphql/presentation'
import { formatDateTime } from '#/lib/format'
import { useLocale, useTranslator } from '#/lib/i18n'
import { useWorkspace } from '#/lib/workspace'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import {
  GroupKindChip,
  GroupStatusChip,
} from '#/modules/user-management/groups/components/group-status'
import { resolveLocalizedText } from '#/lib/localized-metadata'
import {
  isGroupOrder,
  groupsFilterDraft,
  groupsQueryVariables,
  GROUP_PAGE_SIZE,
  groupsAppliedFilters,
  groupsFormSearch,
  groupsSearchKey,
  hasGroupFilters,
  type GroupsFilterDraft,
  type GroupsFilters,
  type GroupsSearch,
} from '#/modules/user-management/groups/lib/groups-search'
import { useConsoleQuery } from '#/lib/graphql/use-console-query'
import { rbacScope, type RbacScope } from '#/lib/rbac-scope'
import { RbacAccessRestricted } from '#/components/role-access'
import {
  UserSelectField,
  UserTextField,
} from '#/components/form-fields'

type GroupRow = NonNullable<ConsoleGroupsQuery['groups']>['edges'][number]['node']

function GroupsTable({
  groups,
  scope,
  onChanged,
  ...controls
}: {
  groups: NonNullable<ConsoleGroupsQuery['groups']>['edges']
  scope: RbacScope
  onChanged: () => void
} & ResourceTableControls) {
  const navigate = useNavigate()
  const t = useTranslator()
  // One confirmation at a time, mounted outside the row menus.
  const stateDialog = useOverlayState()
  const deleteDialog = useOverlayState()
  const [target, setTarget] = useState<GroupRow | null>(null)
  const { locale, timeZone } = useLocale()
  const items = groups.map(({ node }) => {
    const name =
      resolveLocalizedText(node.names, locale) ?? node.name ?? node.id
    const description =
      resolveLocalizedText(node.descriptions, locale) ?? node.description
    return { id: node.id, node, name, description }
  })
  return (
    <>
      <ResourceTable
        id="groups"
        label={t('groupsTableLabel')}
        items={items}
        {...controls}
        columns={[
          {
            id: 'group',
            label: t('groupsColumnGroup'),
            primary: true,
            render: (row) => {
              const { node, name, description } = row
              return (
                <>
                  <div className="min-w-56">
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
                </>
              )
            },
          },
          {
            id: 'kind',
            label: t('groupsColumnKind'),
            render: (row) => {
              const { node } = row
              return (
                <>
                  <GroupKindChip builtIn={node.builtIn} />
                </>
              )
            },
          },
          {
            id: 'status',
            label: t('groupsColumnStatus'),
            render: (row) => {
              const { node } = row
              return (
                <>
                  <GroupStatusChip enabled={node.enabled} />
                </>
              )
            },
          },
          {
            id: 'created',
            label: t('groupsColumnCreated'),
            sort: 'CREATED_AT',
            render: (row) => {
              const { node } = row
              return (
                <>
                  <span className="whitespace-nowrap text-sm">
                    {formatDateTime(node.createdAt, locale, timeZone)}
                  </span>
                </>
              )
            },
          },
          {
            id: 'updated',
            label: t('groupsColumnUpdated'),
            render: (row) => {
              const { node } = row
              return (
                <>
                  <span className="whitespace-nowrap text-sm">
                    {formatDateTime(node.updatedAt, locale, timeZone)}
                  </span>
                </>
              )
            },
          },
          {
            id: 'actions',
            label: t('groupsColumnActions'),
            render: (row) => {
              const { node, name } = row
              return (
                <>
                  <TableRowActions
                    subject={name}
                    actions={[
                      {
                        id: 'view',
                        label: t('tableActionViewDetails'),
                        section: 'open',
                        onAction: () => {
                          void navigate({
                            to: '/groups/$groupId',
                            params: { groupId: node.id },
                          })
                        },
                      },
                      {
                        id: 'members',
                        label: t('tableActionMembers'),
                        section: 'navigate',
                        onAction: () => {
                          void navigate({
                            to: '/groups/$groupId/members',
                            params: { groupId: node.id },
                          })
                        },
                      },
                      copyIdAction(node.id, t),
                      ...(!node.builtIn && scope.groupsWrite
                        ? [
                            {
                              id: 'state',
                              operation: ConsoleSetGroupEnabledDocument,
                              label: t(node.enabled ? 'tableActionDisable' : 'tableActionEnable'),
                              section: 'state' as const,
                              isDisabled: !node.version,
                              onAction: () => {
                                setTarget(node)
                                stateDialog.open()
                              },
                            },
                          ]
                        : []),
                      ...(!node.builtIn && scope.groupsDelete
                        ? [
                            {
                              id: 'delete',
                              operation: ConsoleDeleteGroupDocument,
                              label: t('tableActionDelete'),
                              section: 'danger' as const,
                              isDisabled: !node.version,
                              onAction: () => {
                                setTarget(node)
                                deleteDialog.open()
                              },
                            },
                          ]
                        : []),
                    ]}
                  />
                </>
              )
            },
          },
        ]}
      />
      {target ? (
        <>
          <GroupStateDialog
            key={`state:${target.id}:${target.version}`}
            state={stateDialog}
            action={target.enabled ? 'disable' : 'enable'}
            group={target}
            onCommitted={onChanged}
            onReload={onChanged}
          />
          <GroupDeleteDialog
            key={`delete:${target.id}:${target.version}`}
            state={deleteDialog}
            group={target}
            onCommitted={() => {
              flash.success(t('groupsDeletedToast'))
              onChanged()
            }}
            onReload={onChanged}
          />
        </>
      ) : null}
    </>
  )
}

export function GroupsListPage({ search }: { search: GroupsSearch }) {
  const t = useTranslator()
  const navigate = useNavigate()
  const workspace = useWorkspace()
  const scope = useMemo(
    () => rbacScope(workspace.data?.effectivePermissions),
    [workspace.data?.effectivePermissions],
  )
  // The URL always mirrors the filter form; queries use the applied filters.
  const draft = groupsFilterDraft(search)
  const { applied, go } = useUrlFilters<GroupsSearch, GroupsFilters>({
    search,
    keyOf: groupsSearchKey,
    appliedOf: groupsAppliedFilters,
    navigate: (next, { replace }) =>
      void navigate({ to: '/groups', search: next, replace }),
  })
  const appliedSearch: GroupsSearch = {
    ...applied,
    order: search.order,
    size: search.size,
    after: search.after,
    before: search.before,
  }
  const appliedKey = groupsSearchKey(appliedSearch)
  const variables = useMemo<ConsoleGroupsQueryVariables | null>(
    () => (scope.groupsRead ? groupsQueryVariables(appliedSearch) : null),
    [appliedKey, scope.groupsRead],
  )
  const groups = useConsoleQuery<
    ConsoleGroupsQuery,
    ConsoleGroupsQueryVariables
  >(
    ConsoleGroupsDocument,
    variables,
    Boolean(variables),
    'missing_group_connection',
    { keepPreviousData: true },
  )

  const changeForm = (next: GroupsFilterDraft) =>
    go({ ...search, ...groupsFormSearch(next) }, { replace: true })

  const reset = () => go({ size: search.size }, { apply: {} })

  const apply = () => {
    const filters = groupsAppliedFilters(search)
    const next: GroupsSearch = {
      ...search,
      ...filters,
      after: undefined,
      before: undefined,
    }
    // Applying the filters already in effect on the first page reloads them.
    if (groupsSearchKey(next) === appliedKey) void groups.refresh()
    go(next, { apply: filters })
  }

  const pager = useCursorPagination({
    search,
    variables,
    onNavigate: (cursor) =>
      go({ ...search, after: undefined, before: undefined, ...cursor }),
  })

  const filters = (
    <form
      aria-label={t('groupsFiltersTitle')}
      onSubmit={(event) => {
        event.preventDefault()
        apply()
      }}
      className="flex flex-wrap items-start gap-2"
    >
      <div className="w-full sm:w-72">
        <UserTextField
          name="q"
          label={t('groupsFilterSearchLabel')}
          hideLabel
          value={draft.q}
          onChange={(value) => changeForm({ ...draft, q: value })}
          placeholder={t('groupsFilterSearchPlaceholder')}
          maxLength={256}
        />
      </div>
      <div className="w-36">
        <UserSelectField
          name="enabled"
          label={t('groupsFilterEnabledLabel')}
          hideLabel
          value={draft.enabled}
          onChange={(value) => {
            if (
              value === 'any' ||
              value === 'enabled' ||
              value === 'disabled'
            ) {
              changeForm({ ...draft, enabled: value })
            }
          }}
          options={[
            { id: 'any', label: t('groupsFilterAny') },
            { id: 'enabled', label: t('groupsFilterEnabledOnly') },
            { id: 'disabled', label: t('groupsFilterDisabledOnly') },
          ]}
        />
      </div>

      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="outline">
          {t('groupsApplyFilters')}
        </Button>
        <Button type="button" variant="ghost" onClick={reset}>
          {t('groupsResetFilters')}
        </Button>
      </div>
    </form>
  )

  const header = (
    <PageHeader
      title={t('groupsTitle')}
      description={t('groupsDescription')}
      actions={
        scope.groupsWrite ? (
          <Button onClick={() => void navigate({ to: '/groups/new' })}>
            <Plus className="size-4" aria-hidden="true" />
            {t('groupsNewAction')}
          </Button>
        ) : undefined
      }
    />
  )

  let tableRendered = false
  function content() {
    if (!scope.groupsRead) {
      return (
        <RbacAccessRestricted
          title="groupsNoReadTitle"
          description="groupsNoReadDescription"

          onBack={() => void navigate({ to: '/' })}
          backLabel="goHome"
        />
      )
    }

    if (groups.stepUp && groups.status === 'error') {
      return (
        <StepUpPanel
          stepUp={groups.stepUp}
          hideDetails
          description={t('rbacStepUpDescription')}
          note={t('rbacStepUpNote')}
        />
      )
    }

    if (groups.status === 'error') {
      return (
        <AsyncState
          kind={groups.forbidden ? 'forbidden' : 'error'}
          title={t(failureTitleKey(groups.failure, groups.forbidden))}
          description={t(
            failureDescriptionKey(groups.failure, groups.forbidden),
          )}
          requestId={groups.requestId}
          traceId={groups.traceId}
          issues={groups.errors}
          onRetry={() => void groups.refresh()}
        />
      )
    }

    if (groups.status !== 'ready' || !groups.data) {
      return (
        <div
          className="space-y-3 rounded-lg border border-border bg-card p-4"
          role="status"
          aria-live="polite"
          aria-label={t('groupsTableLoading')}
        >
          <span className="sr-only">{t('groupsTableLoading')}</span>
          <Skeleton className="h-10 w-full rounded-lg" />
          {Array.from({ length: 5 }, (_, index) => (
            <Skeleton key={index} className="h-14 w-full rounded-lg" />
          ))}
        </div>
      )
    }

    const connection = groups.data.groups
    const edges = connection.edges
    const emptyState = (() => {
      if (edges.length === 0) {
        if (hasGroupFilters(appliedSearch) || search.after || search.before) {
          return (
            <AsyncState
              kind="empty"
              compact
              title={t('groupsNoResultsTitle')}
              description={t('groupsNoResultsDescription')}
              action={
                <Button variant="outline" onClick={reset}>
                  {t('groupsClearFilters')}
                </Button>
              }
            />
          )
        }
        return (
          <AsyncState
            kind="empty"
            compact
            title={t('groupsEmptyTitle')}
            description={t('groupsEmptyDescription')}
            action={
              scope.groupsWrite ? (
                <Button onClick={() => void navigate({ to: '/groups/new' })}>
                  <Plus className="size-4" aria-hidden="true" />
                  {t('groupsNewAction')}
                </Button>
              ) : undefined
            }
          />
        )
      }
      return undefined
    })()

    const { pageInfo } = connection
    tableRendered = true
    return (
      <div className="space-y-4">
        {groups.partial ? (
          <Alert variant="default" className="text-warning">
            <TriangleAlert aria-hidden="true" />
            <AlertTitle>{t('groupsPartialTitle')}</AlertTitle>
            <AlertDescription>{t('groupsPartialDescription')}</AlertDescription>
            <RequestCorrelation
              requestId={groups.requestId}
              traceId={groups.traceId}
            />
            <ErrorDetails issues={groups.errors} />
          </Alert>
        ) : null}
        <GroupsTable
          filters={filters}
          emptyState={emptyState}
          groups={edges}
          scope={scope}
          onChanged={() => void groups.refresh()}
          order={search.order}
          onOrderChange={(order) => {
            if (order === undefined || isGroupOrder(order))
              go({ ...search, order, after: undefined, before: undefined })
          }}
          refreshing={groups.refreshing}
          onRefresh={() => void groups.refresh()}
          pagination={
            <CursorPagination
              label={t('groupsPaginationLabel')}
              pageCount={edges.length}
              totalCount={connection.totalCount}
              pageInfo={pageInfo}
              controller={pager}
              isDisabled={groups.refreshing}
              pageSize={search.size ?? GROUP_PAGE_SIZE}
              onPageSizeChange={(size) =>
                go({ ...search, size, after: undefined, before: undefined })
              }
            />
          }
        />
      </div>
    )
  }

  const body = content()
  return (
    <>
      {header}
      <ConsoleWorkspaceGate>
        {tableRendered ? null : <CollectionToolbar filters={filters} />}
        {body}
      </ConsoleWorkspaceGate>
    </>
  )
}
