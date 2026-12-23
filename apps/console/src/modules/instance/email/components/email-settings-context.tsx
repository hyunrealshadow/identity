import { createContext, useContext, useMemo, type ReactNode } from 'react'

import {
  ConsoleEmailSettingsDocument,
  type ConsoleEmailSettingsQuery,
  type ConsoleEmailSettingsQueryVariables,
} from '#/generated/graphql'
import { useConsoleQuery, type ConsoleQueryState } from '#/lib/graphql/use-console-query'
import { useWorkspace } from '#/lib/workspace'
import { useReadBlocker } from '../../components/read-blocker'
import { SettingsDraftsProvider } from '../../components/settings-drafts'
import type { EmailSettings } from '../lib/email-form'
import { emailScope, type EmailScope } from '../lib/email-scope'

interface EmailSettingsContextValue {
  settings: EmailSettings | null
  query: ConsoleQueryState<ConsoleEmailSettingsQuery>
  scope: EmailScope
  /** Workspace permissions are still loading, so a missing scope is not yet a denial. */
  permissionsPending: boolean
}

const EmailSettingsContext = createContext<EmailSettingsContextValue | null>(null)

export function useEmailSettings() {
  const value = useContext(EmailSettingsContext)
  if (!value) throw new Error('Email settings context is missing')
  return value
}

const noVariables: ConsoleEmailSettingsQueryVariables = {}

/** The stored email settings and what the signed-in user may do with them. */
export function EmailSettingsProvider({ children }: { children: ReactNode }) {
  const workspace = useWorkspace()
  const permissions = workspace.data?.effectivePermissions
  const scope = useMemo(() => emailScope(permissions), [permissions])
  const query = useConsoleQuery<
    ConsoleEmailSettingsQuery,
    ConsoleEmailSettingsQueryVariables
  >(
    ConsoleEmailSettingsDocument,
    scope.read ? noVariables : null,
    scope.read,
    'missing_email_settings',
  )
  const settings = query.data?.emailSettings ?? null
  const permissionsPending =
    !permissions && (workspace.status === 'idle' || workspace.status === 'loading')
  const value = useMemo(
    () => ({ settings, query, scope, permissionsPending }),
    [settings, query, scope, permissionsPending],
  )
  return (
    <EmailSettingsContext.Provider value={value}>
      <SettingsDraftsProvider>{children}</SettingsDraftsProvider>
    </EmailSettingsContext.Provider>
  )
}

/** What a section shows when these settings cannot be read. Null means render. */
export function useEmailSettingsBlocker(): ReactNode | null {
  const { scope, query, permissionsPending } = useEmailSettings()
  return useReadBlocker({
    denied: !scope.read && !permissionsPending,
    query,
    title: 'emailNoReadTitle',
    description: 'emailNoReadDescription',
  })
}
