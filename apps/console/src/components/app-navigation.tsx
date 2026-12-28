import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from '@unrealshadow/ui-kit/components/sidebar'
import { Link, useMatchRoute } from '@tanstack/react-router'
import {
  AppWindow,
  Boxes,
  KeyRound,
  LayoutDashboard,
  Mail,
  ScrollText,
  Settings,
  Shield,
  UserRound,
  UsersRound,
  VenetianMask,
  type LucideIcon,
} from 'lucide-react'

import { useTranslator, type MessageKey } from '#/lib/i18n'

interface NavEntry {
  label: MessageKey
  to?:
    | '/'
    | '/users'
    | '/groups'
    | '/roles'
    | '/clients'
    | '/resources'
    | '/audit-events'
    | '/pseudonyms'
    | '/settings'
    | '/keys'
    | '/email'
  icon: LucideIcon
}

interface NavGroup {
  label: MessageKey
  entries: NavEntry[]
}

const overviewEntry: NavEntry = {
  label: 'navOverview',
  to: '/',
  icon: LayoutDashboard,
}

const groups: NavGroup[] = [
  {
    label: 'navClientManagement',
    entries: [
      { label: 'navClients', to: '/clients', icon: AppWindow },
      { label: 'navResources', to: '/resources', icon: Boxes },
    ],
  },
  {
    label: 'navUserManagement',
    entries: [
      { label: 'navUsers', to: '/users', icon: UserRound },
      { label: 'navGroups', to: '/groups', icon: UsersRound },
      { label: 'navRoles', to: '/roles', icon: Shield },
    ],
  },
  {
    label: 'navAudit',
    entries: [
      { label: 'navAuditLog', to: '/audit-events', icon: ScrollText },
      { label: 'navPseudonyms', to: '/pseudonyms', icon: VenetianMask },
    ],
  },
  {
    label: 'navInstance',
    entries: [
      { label: 'navSettings', to: '/settings', icon: Settings },
      { label: 'navKeys', to: '/keys', icon: KeyRound },
      { label: 'navEmail', to: '/email', icon: Mail },
    ],
  },
]

function brandInitials(value: string): string {
  const words = value.trim().split(/\s+/u).filter(Boolean)
  const [first, second] = words
  if (!first) return ''
  const firstCharacters = Array.from(first)
  if (!second) return firstCharacters.slice(0, 2).join('').toLocaleUpperCase()
  return `${firstCharacters[0] ?? ''}${Array.from(second)[0] ?? ''}`.toLocaleUpperCase()
}

export function Brand({
  displayName,
  collapsed = false,
}: {
  displayName: string
  collapsed?: boolean
}) {
  const t = useTranslator()
  const consoleLabel = t('consoleLabel')
  const accessibleName = displayName.trim() || consoleLabel
  const initials = brandInitials(accessibleName)
  return (
    <div
      className={`flex min-w-0 items-center gap-2.5 ${collapsed ? 'justify-center' : ''}`}
    >
      {collapsed ? (
        <span
          className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-xs font-semibold tracking-tight text-foreground"
          title={accessibleName}
        >
          <span aria-hidden="true">{initials}</span>
          <span className="sr-only">{accessibleName}</span>
        </span>
      ) : (
        <span className="min-w-0">
          <span className="block truncate text-sm font-semibold tracking-tight text-foreground">
            {displayName}
          </span>
          <span className="block truncate text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
            {consoleLabel}
          </span>
        </span>
      )}
    </div>
  )
}

export function AppSidebar({ displayName }: { displayName: string }) {
  const t = useTranslator()
  const matchRoute = useMatchRoute()
  const { state, isMobile, setOpenMobile } = useSidebar()
  const collapsed = state === 'collapsed' && !isMobile

  const renderEntry = (entry: NavEntry) => {
    const Icon = entry.icon
    const label = t(entry.label)
    if (!entry.to) {
      return (
        <SidebarMenuItem key={entry.label}>
          <SidebarMenuButton
            disabled
            aria-disabled="true"
            tooltip={`${label}. ${t('plannedLater')}`}
          >
            <Icon aria-hidden="true" />
            <span>{label}</span>
            <span className="sr-only">{t('plannedLater')}</span>
          </SidebarMenuButton>
        </SidebarMenuItem>
      )
    }

    const isActive = Boolean(
      matchRoute({ to: entry.to, fuzzy: entry.to !== '/' }),
    )
    return (
      <SidebarMenuItem key={entry.label}>
        <SidebarMenuButton
          isActive={isActive}
          tooltip={label}
          render={
            <Link
              to={entry.to}
              onClick={() => {
                if (isMobile) setOpenMobile(false)
              }}
            />
          }
        >
          <Icon aria-hidden="true" />
          <span>{label}</span>
        </SidebarMenuButton>
      </SidebarMenuItem>
    )
  }

  return (
    <Sidebar id="console-sidebar" collapsible="icon">
      <SidebarHeader className="h-16 justify-center border-b border-sidebar-border px-4 group-data-[collapsible=icon]:px-2">
        <Brand displayName={displayName} collapsed={collapsed} />
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupContent>
            <SidebarMenu>{renderEntry(overviewEntry)}</SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
        {groups.map((group) => (
          <SidebarGroup key={group.label}>
            <SidebarGroupLabel>{t(group.label)}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.entries.map((entry) => renderEntry(entry))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
    </Sidebar>
  )
}
