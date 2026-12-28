import { ConsoleAssignUserRolesDocument } from '#/generated/graphql'
import { OperationDialogButton } from '#/components/operation-dialog-button'
import {
  RelationPagination,
  CandidateSearch,
  CandidateResults,
} from '../../components/relation-picker'
import { RelationDialog } from '../../components/relation-dialog'
import { useRelationMutation } from '../../lib/relation-mutation'

import { Badge } from '@unrealshadow/ui-kit/components/badge'
import { RadioGroup, RadioGroupItem } from '@unrealshadow/ui-kit/components/radio-group'
import { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'

import { UserPlus } from 'lucide-react'
import { useMemo, useState } from 'react'

import {
  ConsoleUserRoleVersionDocument,
  ConsoleUsersDocument,
  type ConsoleRoleQuery,
  type ConsoleUserRoleVersionQuery,
  type ConsoleUserRoleVersionQueryVariables,
  type ConsoleUsersQuery,
  type ConsoleUsersQueryVariables,
} from '#/generated/graphql'

import { useLocale, useTranslator } from '#/lib/i18n'
import { flash } from '#/lib/flash'
import { useGraphQL } from '#/lib/graphql/use-graphql'

import { useRoleMutations } from '#/modules/user-management/roles/hooks/role-mutations'
import {
  roleDisplayName,
  withRoleDisplayFields,
} from '#/lib/localized-display'
import { useConsoleQuery } from '#/lib/graphql/use-console-query'
import { cursorPage } from '#/lib/cursor-page'
import { clearDraft } from '#/lib/draft-storage'
import { useDialogDraft } from '../../lib/dialog-draft'

const USER_PICKER_PAGE_SIZE = 10

function decodeSelection(stored: unknown): string | null {
  return stored &&
    typeof stored === 'object' &&
    'userId' in stored &&
    typeof stored.userId === 'string'
    ? stored.userId
    : null
}

export function AssignUserDialog({
  role,
  onAssigned,
  onReload,
  reloadPending,
}: {
  role: NonNullable<ConsoleRoleQuery['role']>
  onAssigned: () => void
  onReload: () => void
  reloadPending: boolean
}) {
  const t = useTranslator()
  const { locale } = useLocale()
  const state = useOverlayState()
  const request = useGraphQL()
  const mutations = useRoleMutations()
  const roleName = roleDisplayName(withRoleDisplayFields(role), locale)
  const draftKey = `identity.console.role-user-assign.${role.id}`
  const [query, setQuery] = useState('')
  const [appliedQuery, setAppliedQuery] = useState('')
  const [after, setAfter] = useState<string | undefined>()
  const [before, setBefore] = useState<string | undefined>()
  const mutation = useRelationMutation()
  const { setFeedback, pending } = mutation
  const [localError, setLocalError] = useState<string | null>(null)
  const [selectedUserId, setSelectedUserId] = useDialogDraft(
    draftKey,
    state.isOpen,
    decodeSelection,
    null,
    () => {
      setQuery('')
      setAppliedQuery('')
      setAfter(undefined)
      setBefore(undefined)
      setFeedback(null)
      setLocalError(null)
    },
    (value) => ({ userId: value }),
  )

  const variables = useMemo<ConsoleUsersQueryVariables | null>(
    () =>
      state.isOpen
        ? {
            filter: appliedQuery ? { query: appliedQuery } : {},
            orderBy: 'USERNAME_ASC',
            ...cursorPage(USER_PICKER_PAGE_SIZE, after, before),
          }
        : null,
    [after, appliedQuery, before, state.isOpen],
  )
  const users = useConsoleQuery<ConsoleUsersQuery, ConsoleUsersQueryVariables>(
    ConsoleUsersDocument,
    variables,
    Boolean(variables),
    'missing_user_connection',
    { keepPreviousData: true },
  )

  async function submit() {
    if (!selectedUserId) {
      setLocalError(t('roleUsersSelectUserRequired'))
      return
    }
    setLocalError(null)
    await mutation.run(async () => {
      const versionResult = await request<
        ConsoleUserRoleVersionQuery,
        ConsoleUserRoleVersionQueryVariables
      >(
        ConsoleUserRoleVersionDocument,
        { userId: selectedUserId },
        'ConsoleUserRoleVersion',
      )
      const version = versionResult.data?.user?.roles.userVersion ?? ''
      if (
        !mutation.accept(
          versionResult,
          version || null,
          'missing_user_authorization_version',
        )
      )
        return

      const result = await mutations.assignUserRoles({
        userId: selectedUserId,
        roleIds: [role.id],
        expectedUserVersion: version,
      })
      const payload = result.data?.assignUserRoles ?? null
      if (
        !mutation.accept(result, payload, 'missing_assign_user_roles_payload')
      )
        return
      clearDraft(draftKey)
      state.close()
      flash.success(t('roleUserAssignedToast'), {
        description:
          payload.createdCount > 0
            ? t('roleUserAssignedCommitted', { count: payload.createdCount })
            : t('roleUserAlreadyAssigned'),
      })
      if (result.partial) flash.warning(t('rbacPartialMutationNote'))
      onAssigned()
    }, 'assign_user_roles_request_failed')
  }
  const connection = users.data?.users ?? null
  const edges = connection?.edges ?? []

  return (
    <>
      <OperationDialogButton
        operation={ConsoleAssignUserRolesDocument}
        onOpen={state.open}
      >
        <UserPlus className="size-4" aria-hidden="true" />
        {t('roleUsersAssignAction')}
      </OperationDialogButton>
      <RelationDialog
        state={state}
        mutation={mutation}
        title={t('roleUsersAssignTitle')}
        confirm={t('roleUsersAssignConfirm')}
        disabled={!selectedUserId}
        error={localError}
        onSubmit={() => void submit()}
        onReload={onReload}
        reloadPending={reloadPending}
      >
        <p className="text-sm leading-6 text-muted-foreground">
          {t('roleUsersAssignDescription', { role: roleName })}
        </p>
        <CandidateSearch
          label={t('roleUsersSearchUsers')}
          value={query}
          onChange={setQuery}
          onSearch={() => {
            setAppliedQuery(query.trim())
            setAfter(undefined)
            setBefore(undefined)
          }}
        />

        <CandidateResults
          query={users}
          count={edges.length}
          label={t('roleUsersSearchUsers')}
          empty={t('roleUsersNoCandidates')}
        >
          <RadioGroup
            className="gap-0 divide-y divide-border"
            aria-label={t('roleUsersSearchUsers')}
            value={selectedUserId ?? ''}
            onValueChange={(next) => setSelectedUserId(String(next))}
          >
            {edges.map(({ node }) => (
              <label
                key={node.id}
                className="flex cursor-pointer items-start gap-3 p-3 hover:bg-surface-hover"
              >
                <RadioGroupItem value={node.id} className="mt-1" />
                <span className="min-w-0">
                  <span className="block text-sm font-medium">
                    {node.username}
                  </span>
                  <span className="block break-all text-xs text-muted-foreground">
                    {node.email}
                  </span>
                  <span className="mt-1 flex gap-1">
                    {node.enabled === null ||
                    node.enabled === undefined ? null : (
                      <Badge
                        variant="secondary"
                        className={node.enabled ? 'text-success' : undefined}
                      >
                        {t(node.enabled ? 'usersEnabled' : 'usersDisabled')}
                      </Badge>
                    )}
                    {node.locked ? (
                      <Badge variant="secondary" className="text-warning">
                        {t('usersLocked')}
                      </Badge>
                    ) : null}
                  </span>
                </span>
              </label>
            ))}
          </RadioGroup>
        </CandidateResults>
        {connection ? (
          <RelationPagination
            connection={connection}
            variables={variables}
            after={after}
            before={before}
            onNavigate={(page) => {
              setAfter(page.after)
              setBefore(page.before)
            }}
            label={t('roleUsersPagination')}
            isDisabled={users.refreshing || users.status !== 'ready' || pending}
          />
        ) : null}
      </RelationDialog>
    </>
  )
}
