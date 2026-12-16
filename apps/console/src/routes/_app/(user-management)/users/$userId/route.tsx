import { Outlet, createFileRoute, useChildMatches, useLocation } from '@tanstack/react-router'

import { UserDetailLayout as SharedUserDetailLayout } from '#/modules/user-management/users/components/user-detail-layout'

export const Route = createFileRoute('/_app/(user-management)/users/$userId')({
  staticData: {
    breadcrumbs: [
      { label: 'navUserManagement', link: false },
      { label: 'usersTitle', to: '/users' },
      { label: 'usersDetailTitle' },
    ],
  },
  component: UserDetailLayout,
})

function UserDetailLayout() {
  const { userId } = Route.useParams()
  const pathname = useLocation({ select: (location) => location.pathname })
  // Follow the child the Outlet renders, not the pathname: during a transition the
  // location changes first, and the outgoing tab page still needs the detail context.
  const editing = useChildMatches({
    select: (matches) => matches[0]?.routeId === '/_app/(user-management)/users/$userId/edit',
  })
  if (editing) return <Outlet />
  const tab = pathname.endsWith('/groups')
    ? '/users/$userId/groups'
    : pathname.endsWith('/roles')
      ? '/users/$userId/roles'
      : pathname.endsWith('/permissions')
        ? '/users/$userId/permissions'
        : pathname.endsWith('/security')
          ? '/users/$userId/security'
          : '/users/$userId'
  return (
    <SharedUserDetailLayout key={userId} userId={userId} current={tab}>
      <Outlet />
    </SharedUserDetailLayout>
  )
}
