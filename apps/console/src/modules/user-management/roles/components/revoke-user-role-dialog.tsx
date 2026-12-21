import { ConsoleRevokeUserRolesDocument } from '#/generated/graphql'
import { useOverlayState } from '@unrealshadow/ui-kit/hooks/use-overlay-state'
import { useNavigate } from '@tanstack/react-router'

import { TableRowActions, type TableRowAction } from '#/components/table-row-actions'
import { useTranslator } from '#/lib/i18n'
import { flash } from '#/lib/flash'
import { RelationDialog } from '../../components/relation-dialog'
import { useRelationMutation } from '../../lib/relation-mutation'
import { useRoleMutations } from '../hooks/role-mutations'

interface Props {
  /** The user-role assignment to revoke, addressed by its two endpoints. */
  assignment: {
    userId: string
    roleId: string
    userVersion: string | null | undefined
  }
  /** Display name of the other endpoint: the role on a user, or the user on a role. */
  label: string
  canView?: boolean
  canRevoke?: boolean
  extraActions?: TableRowAction[]
  onRevoked: () => void
  onReload: () => void
  reloadPending: boolean
}

function RevokeAssignmentDialog({
  assignment,
  label,
  canView = true,
  canRevoke = true,
  extraActions = [],
  perspective,
  onRevoked,
  onReload,
  reloadPending,
}: Props & { perspective: 'role' | 'user' }) {
  const t = useTranslator()
  const navigate = useNavigate()
  const state = useOverlayState()
  const mutation = useRelationMutation()
  const mutations = useRoleMutations()
  const fromUser = perspective === 'user'
  const userVersion = assignment.userVersion
  const actions: TableRowAction[] = [
    ...(canView
      ? [
          {
            id: 'view',
            label: t(fromUser ? 'tableActionViewRole' : 'tableActionViewUser'),
            section: 'open' as const,
            onAction: () =>
              void (fromUser
                ? navigate({ to: '/roles/$roleId', params: { roleId: assignment.roleId } })
                : navigate({ to: '/users/$userId', params: { userId: assignment.userId } })),
          },
        ]
      : []),
    ...extraActions,
    ...(canRevoke
      ? [
          {
            id: 'revoke',
            operation: ConsoleRevokeUserRolesDocument,
            label: t('tableActionRevoke'),
            section: 'danger' as const,
            onAction: () => {
              mutation.setFeedback(null)
              state.open()
            },
          },
        ]
      : []),
  ]
  if (actions.length === 0) return null
  return (
    <>
      <TableRowActions subject={label} actions={actions} />
      {canRevoke ? (
        <RelationDialog
          state={state}
          mutation={mutation}
          size="md"
          danger
          disabled={!userVersion}
          title={t(fromUser ? 'userRolesRevokeTitle' : 'roleUsersRevokeTitle')}
          confirm={t(
            fromUser ? 'userRolesRevokeConfirm' : 'roleUsersRevokeConfirm',
          )}
          onReload={onReload}
          reloadPending={reloadPending}
          onSubmit={() =>
            void mutation.run(async () => {
              if (!userVersion) return
              const result = await mutations.revokeUserRoles({
                userId: assignment.userId,
                roleIds: [assignment.roleId],
                expectedUserVersion: userVersion,
              })
              const payload = result.data?.revokeUserRoles
              if (
                !mutation.accept(
                  result,
                  payload,
                  'missing_revoke_user_roles_payload',
                )
              )
                return
              state.close()
              flash.success(
                t(fromUser ? 'userRolesRevokedToast' : 'roleUserRevokedToast'),
                {
                  description: t(
                    fromUser
                      ? 'userRolesRevokedCommitted'
                      : 'roleUserRevokedCommitted',
                    { count: payload.revokedCount },
                  ),
                },
              )
              if (result.partial) flash.warning(t('rbacPartialMutationNote'))
              onRevoked()
            }, 'revoke_user_roles_request_failed')
          }
        >
          <p className="text-sm leading-6 text-muted-foreground">
            {fromUser
              ? t('userRolesRevokeDescription', { role: label })
              : t('roleUsersRevokeDescription', { user: label })}
          </p>
        </RelationDialog>
      ) : null}
    </>
  )
}

export function RevokeUserRoleDialog(props: Props) {
  return <RevokeAssignmentDialog perspective="user" {...props} />
}
export function RevokeRoleFromUserDialog(props: Props) {
  return <RevokeAssignmentDialog perspective="role" {...props} />
}
