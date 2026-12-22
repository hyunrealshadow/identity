import { Shield, UsersRound } from 'lucide-react'

import { TextLink } from '#/components/text-link'
import { useTranslator } from '#/lib/i18n'

/**
 * The role or group that access comes from. The icon, the same as in the
 * navigation, tells the two apart, as a role and a group may share a name.
 * Without `name` the reader may not open the source, and only its kind shows.
 */
export function AuthorizationSource({
  kind,
  id,
  name,
}: {
  kind: 'role' | 'group'
  id: string
  name?: string
}) {
  const t = useTranslator()
  const Icon = kind === 'role' ? Shield : UsersRound
  const kindLabel = t(kind === 'role' ? 'rbacRoleSource' : 'rbacGroupSource')
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5 text-sm">
      <Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      {name === undefined ? (
        kindLabel
      ) : (
        <>
          <span className="sr-only">{kindLabel}</span>
          {kind === 'role' ? (
            <TextLink to="/roles/$roleId" params={{ roleId: id }}>
              {name}
            </TextLink>
          ) : (
            <TextLink to="/groups/$groupId" params={{ groupId: id }}>
              {name}
            </TextLink>
          )}
        </>
      )}
    </span>
  )
}
