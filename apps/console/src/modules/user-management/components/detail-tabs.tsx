import { Tabs, TabsList, TabsTrigger } from '@unrealshadow/ui-kit/components/tabs'
import { Link } from '@tanstack/react-router'
import type { LucideIcon } from 'lucide-react'
import { Info, KeyRound, LockKeyhole, Shield, UserRound, UsersRound } from 'lucide-react'

import { useTranslator, type MessageKey } from '#/lib/i18n'

interface DetailTab {
  label: MessageKey
  to:
    | '/users/$userId'
    | '/users/$userId/groups'
    | '/users/$userId/roles'
    | '/users/$userId/permissions'
    | '/users/$userId/security'
    | '/roles/$roleId'
    | '/roles/$roleId/permissions'
    | '/roles/$roleId/users'
    | '/roles/$roleId/groups'
    | '/groups/$groupId'
    | '/groups/$groupId/members'
    | '/groups/$groupId/roles'
  icon: LucideIcon
}

function DetailTabNav({
  ariaLabel,
  tabs,
  params,
  current,
}: {
  ariaLabel: string
  tabs: ReadonlyArray<DetailTab>
  params: { userId: string } | { roleId: string } | { groupId: string }
  current: DetailTab['to']
}) {
  const t = useTranslator()
  return (
    <Tabs value={current} className="mb-4">
      <TabsList aria-label={ariaLabel}>
        {tabs.map((tab) => {
          const Icon = tab.icon
          const active = tab.to === current
          return (
            <TabsTrigger
              key={tab.label}
              value={tab.to}
              nativeButton={false}
              aria-current={active ? 'page' : undefined}
              render={<Link to={tab.to} params={params} activeOptions={{ exact: true }} />}
            >
              <Icon aria-hidden="true" />
              {t(tab.label)}
            </TabsTrigger>
          )
        })}
      </TabsList>
    </Tabs>
  )
}

export function UserDetailTabs({
  userId,
  current,
}: {
  userId: string
  current:
    | '/users/$userId'
    | '/users/$userId/groups'
    | '/users/$userId/roles'
    | '/users/$userId/permissions'
    | '/users/$userId/security'
}) {
  const t = useTranslator()

  // Additional tabs are introduced with their owning feature routes so the
  // detail shell never links to an unimplemented section.
  const tabs: DetailTab[] = [
    {
      label: 'userDetailsTabProfile',
      to: '/users/$userId',
      icon: UserRound,
    },
    {
      label: 'userDetailsTabGroups',
      to: '/users/$userId/groups',
      icon: UsersRound,
    },
    {
      label: 'userDetailsTabRoles',
      to: '/users/$userId/roles',
      icon: Shield,
    },
    {
      label: 'userDetailsTabPermissions',
      to: '/users/$userId/permissions',
      icon: KeyRound,
    },
    {
      label: 'userDetailsTabSecurity',
      to: '/users/$userId/security',
      icon: LockKeyhole,
    },
  ]

  return (
    <DetailTabNav
      ariaLabel={t('userDetailTabsLabel')}
      params={{ userId }}
      current={current}
      tabs={tabs}
    />
  )
}

export function GroupDetailTabs({
  groupId,
  current,
}: {
  groupId: string
  current:
    | '/groups/$groupId'
    | '/groups/$groupId/members'
    | '/groups/$groupId/roles'
}) {
  const t = useTranslator()
  return (
    <DetailTabNav
      ariaLabel={t('groupDetailTabsLabel')}
      params={{ groupId }}
      current={current}
      tabs={[
        {
          label: 'groupTabOverview',
          to: '/groups/$groupId',
          icon: Info,
        },
        {
          label: 'groupTabMembers',
          to: '/groups/$groupId/members',
          icon: UsersRound,
        },
        {
          label: 'groupTabRoles',
          to: '/groups/$groupId/roles',
          icon: Shield,
        },
      ]}
    />
  )
}

export function RoleDetailTabs({
  roleId,
  current,
}: {
  roleId: string
  current:
    | '/roles/$roleId'
    | '/roles/$roleId/permissions'
    | '/roles/$roleId/users'
    | '/roles/$roleId/groups'
}) {
  const t = useTranslator()
  return (
    <DetailTabNav
      ariaLabel={t('roleDetailTabsLabel')}
      params={{ roleId }}
      current={current}
      tabs={[
        {
          label: 'roleTabSettings',
          to: '/roles/$roleId',
          icon: Shield,
        },
        {
          label: 'roleTabPermissions',
          to: '/roles/$roleId/permissions',
          icon: KeyRound,
        },
        {
          label: 'roleTabUsers',
          to: '/roles/$roleId/users',
          icon: UserRound,
        },
        {
          label: 'roleTabGroups',
          to: '/roles/$roleId/groups',
          icon: UsersRound,
        },
      ]}
    />
  )
}
