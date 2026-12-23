import { Outlet, useRouterState } from '@tanstack/react-router'
import { Clock, FileLock2, Globe, KeyRound, LockKeyhole, ShieldCheck, SlidersHorizontal, VenetianMask } from 'lucide-react'

import { PageHeader } from '#/components/page-header'
import { useTranslator } from '#/lib/i18n'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import { SectionTabs, type SectionTab } from '../../components/section-tabs'
import { useKeyAccess } from '../../keys/hooks/key-access'
import { InstanceSettingsProvider, useInstanceSettings } from './instance-settings-context'

type SettingsPath =
  | '/settings'
  | '/settings/protocol'
  | '/settings/authentication'
  | '/settings/session'
  | '/settings/signing-keys'
  | '/settings/request-encryption-keys'
  | '/settings/data-protection-keys'
  | '/settings/pseudonymization-keys'

const tabs: ReadonlyArray<
  SectionTab<SettingsPath> & {
    /** Which read the tab's content needs. */
    read: 'settings' | 'keys'
  }
> = [
  { to: '/settings', label: 'settingsTabGeneral', icon: SlidersHorizontal, read: 'settings' },
  { to: '/settings/protocol', label: 'settingsTabProtocol', icon: Globe, read: 'settings' },
  {
    to: '/settings/authentication',
    label: 'settingsTabAuthentication',
    icon: ShieldCheck,
    read: 'settings',
  },
  { to: '/settings/session', label: 'settingsTabSession', icon: Clock, read: 'settings' },
  { to: '/settings/signing-keys', label: 'settingsTabSigningKeys', icon: KeyRound, read: 'keys' },
  {
    to: '/settings/request-encryption-keys',
    label: 'settingsTabRequestEncryptionKeys',
    icon: FileLock2,
    read: 'keys',
  },
  {
    to: '/settings/data-protection-keys',
    label: 'settingsTabDataProtectionKeys',
    icon: LockKeyhole,
    read: 'keys',
  },
  {
    to: '/settings/pseudonymization-keys',
    label: 'settingsTabPseudonymizationKeys',
    icon: VenetianMask,
    read: 'keys',
  },
]

export function SettingsShell() {
  return (
    <InstanceSettingsProvider>
      <SettingsLayout />
    </InstanceSettingsProvider>
  )
}

function SettingsLayout() {
  const t = useTranslator()
  const { scope, permissionsPending } = useInstanceSettings()
  const { scope: keys } = useKeyAccess()
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  return (
    <>
      <PageHeader title={t('settingsTitle')} description={t('settingsDescription')} />
      <SectionTabs
        label={t('settingsTabs')}
        tabs={tabs}
        pathname={pathname}
        // Every tab stays while permissions load, so the row does not jump.
        visible={(tab) =>
          permissionsPending || (tab.read === 'settings' ? scope.read : keys.read)
        }
      />
      {/* While permissions load, the routed page shows its own skeleton. */}
      <ConsoleWorkspaceGate loading={<Outlet />}>
        <Outlet />
      </ConsoleWorkspaceGate>
    </>
  )
}
