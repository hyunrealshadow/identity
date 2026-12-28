import { Button } from '@unrealshadow/ui-kit/components/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@unrealshadow/ui-kit/components/dropdown-menu'
import { Flashbar } from '@unrealshadow/ui-kit/components/flashbar'
import {
  SidebarInset,
  SidebarProvider,
  SidebarTrigger,
} from '@unrealshadow/ui-kit/components/sidebar'
import { Outlet, useNavigate } from '@tanstack/react-router'
import { ArrowLeftRight, ChevronDown, ExternalLink, LogOut } from 'lucide-react'
import { useEffect, useState, type CSSProperties } from 'react'

import { AppSidebar } from '#/components/app-navigation'
import { AccountAvatar } from '@unrealshadow/ui-kit/components/account-avatar'
import { useAuth } from '#/lib/auth/context'
import { currentReturnTo } from '#/lib/auth/return-to'
import type { IdTokenClaims } from '#/lib/auth/session'
import { useTranslator } from '#/lib/i18n'
import { useRuntimeConfig } from '#/lib/runtime-config'

import {
  AppBreadcrumbs,
  BreadcrumbProvider,
  usePageBreadcrumbs,
} from '#/components/app-breadcrumbs'

const SIDEBAR_STORAGE_KEY = 'identity.console.sidebar.collapsed'

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1'
  } catch {
    return false
  }
}

function displayName(
  claims: IdTokenClaims | undefined,
  unknown: string,
): string {
  const full = [claims?.given_name, claims?.family_name]
    .filter(Boolean)
    .join(' ')
    .trim()
  return (
    full ||
    claims?.nickname ||
    claims?.preferred_username ||
    claims?.name ||
    unknown
  )
}

function emailOf(claims: IdTokenClaims | undefined): string {
  return claims?.email ?? ''
}

function AccountMenu({
  name,
  email,
  picture,
  accountUrl,
  onSwitchAccount,
  onSignOut,
}: {
  name: string
  email: string
  picture?: string | null
  accountUrl: string
  onSwitchAccount: () => void
  onSignOut: () => void
}) {
  const t = useTranslator()
  const label = t('accountMenuFor', { name })
  const avatarLabel = t('accountAvatarLabel', { name })

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button
            variant="ghost"
            size="sm"
            aria-label={label}
            className="h-10 max-w-64 gap-2 px-1.5"
          />
        }
      >
        <AccountAvatar
          name={name}
          picture={picture}
          label={avatarLabel}
        />
        <span className="hidden min-w-0 text-start sm:block">
          <span className="block truncate text-sm font-medium">{name}</span>
          <span className="block truncate text-xs font-normal text-muted-foreground">
            {email}
          </span>
        </span>
        <ChevronDown
          className="hidden size-3.5 text-muted-foreground sm:block"
          aria-hidden="true"
        />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-56">
        <DropdownMenuItem render={<a href={accountUrl} />}>
          <ExternalLink className="text-muted-foreground" aria-hidden="true" />
          {t('accountCenter')}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={onSwitchAccount}>
          <ArrowLeftRight className="text-muted-foreground" aria-hidden="true" />
          {t('switchAccount')}
        </DropdownMenuItem>
        <DropdownMenuItem variant="destructive" onClick={onSignOut}>
          <LogOut aria-hidden="true" />
          {t('signOut')}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function AppShell() {
  return (
    <BreadcrumbProvider>
      <AppShellLayout />
    </BreadcrumbProvider>
  )
}

function AppShellLayout() {
  const t = useTranslator()
  const config = useRuntimeConfig()
  const { claims, signIn, logoutSso } = useAuth()
  const navigate = useNavigate()
  const [collapsed, setCollapsed] = useState(readCollapsed)

  const name = displayName(claims, t('unknown'))
  const email = emailOf(claims)
  const picture = claims?.picture
  const breadcrumbs = usePageBreadcrumbs()
  const title = breadcrumbs.at(-1)?.label ?? t('pageTitleFallback')

  useEffect(() => {
    document.title = `${title} - ${config.displayName}`
  }, [config.displayName, title])

  function handleOpenChange(open: boolean) {
    const next = !open
    setCollapsed(next)
    try {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? '1' : '0')
    } catch {
      // The layout still collapses when storage is unavailable.
    }
  }

  // Signing out ends the Identity session as well, so the next sign-in asks
  // for credentials instead of silently restoring the same account. Without
  // an end-session endpoint the console still clears its own session.
  function signOut() {
    if (!logoutSso()) void navigate({ to: '/logout', replace: true })
  }

  function switchAccount() {
    // Explicit account selection on a normal sign-in. The current page is kept
    // as the safe return target, and no single sign-out is started first.
    void signIn({ selectAccount: true, returnTo: currentReturnTo() })
  }

  return (
    <SidebarProvider
      open={!collapsed}
      onOpenChange={handleOpenChange}
      style={{ '--sidebar-width': '240px' } as CSSProperties}
    >
      <AppSidebar displayName={config.displayName} />
      <SidebarInset className="min-w-0">
        <header className="sticky top-0 z-20 h-16 shrink-0 border-b border-border bg-card/90 backdrop-blur-md">
          <div className="flex h-full items-center gap-2 px-4 sm:px-5 lg:px-6">
            <SidebarTrigger />
            <div className="min-w-0 flex-1">
              <AppBreadcrumbs items={breadcrumbs} />
              <p className="truncate text-sm font-medium text-foreground md:hidden">
                {title}
              </p>
            </div>

            <div className="flex shrink-0 items-center gap-0.5">
              <AccountMenu
                name={name}
                email={email}
                picture={picture}
                accountUrl={config.accountUrl}
                onSwitchAccount={switchAccount}
                onSignOut={signOut}
              />
            </div>
          </div>
        </header>

        <div className="mx-auto w-full max-w-[1280px] flex-1 px-4 py-6 sm:px-5 lg:px-6">
          {/* Outcomes of operations, above the page they changed. It stays
              in view under the header while the page scrolls, on a strip of
              page colour as wide as the content so nothing shows around it. */}
          <Flashbar className="sticky top-16 z-10 -mx-4 -mt-6 mb-2 bg-background px-4 pt-6 pb-4 sm:-mx-5 sm:px-5 lg:-mx-6 lg:px-6" />
          <Outlet />
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}
