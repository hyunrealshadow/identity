import { createContext, useContext, useMemo, type ReactNode } from 'react'

import {
  ConsoleInstanceSettingsDocument,
  type ConsoleInstanceSettingsQuery,
  type ConsoleInstanceSettingsQueryVariables,
} from '#/generated/graphql'
import { useConsoleQuery, type ConsoleQueryState } from '#/lib/graphql/use-console-query'
import { useWorkspace } from '#/lib/workspace'
import { useReadBlocker } from '../../components/read-blocker'
import { SettingsDraftsProvider } from '../../components/settings-drafts'
import type { InstanceSettings } from '../lib/settings-form'
import { settingsScope, type SettingsScope } from '../lib/settings-scope'

interface InstanceSettingsContextValue {
  settings: InstanceSettings | null
  query: ConsoleQueryState<ConsoleInstanceSettingsQuery>
  scope: SettingsScope
  /** Workspace permissions are still loading, so a missing scope is not yet a denial. */
  permissionsPending: boolean
}

const InstanceSettingsContext = createContext<InstanceSettingsContextValue | null>(null)

export function useInstanceSettings() {
  const value = useContext(InstanceSettingsContext)
  if (!value) throw new Error('Instance settings context is missing')
  return value
}

const noVariables: ConsoleInstanceSettingsQueryVariables = {}

/** The stored instance settings and what the signed-in user may do with them. */
export function InstanceSettingsProvider({ children }: { children: ReactNode }) {
  const workspace = useWorkspace()
  const permissions = workspace.data?.effectivePermissions
  const scope = useMemo(() => settingsScope(permissions), [permissions])
  const query = useConsoleQuery<
    ConsoleInstanceSettingsQuery,
    ConsoleInstanceSettingsQueryVariables
  >(
    ConsoleInstanceSettingsDocument,
    scope.read ? noVariables : null,
    scope.read,
    'missing_instance_settings',
  )
  const settings = query.data?.instanceSettings ?? null
  const permissionsPending =
    !permissions && (workspace.status === 'idle' || workspace.status === 'loading')
  const value = useMemo(
    () => ({ settings, query, scope, permissionsPending }),
    [settings, query, scope, permissionsPending],
  )
  return (
    <InstanceSettingsContext.Provider value={value}>
      <SettingsDraftsProvider>{children}</SettingsDraftsProvider>
    </InstanceSettingsContext.Provider>
  )
}

/** What a section shows when these settings cannot be read. Null means render. */
export function useSettingsBlocker(): ReactNode | null {
  const { scope, query, permissionsPending } = useInstanceSettings()
  return useReadBlocker({
    denied: !scope.read && !permissionsPending,
    query,
    title: 'settingsNoReadTitle',
    description: 'settingsNoReadDescription',
  })
}
