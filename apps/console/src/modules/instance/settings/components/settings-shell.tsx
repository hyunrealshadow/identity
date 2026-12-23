import { Outlet, useRouterState } from '@tanstack/react-router'
import { Clock, Globe, ShieldCheck, SlidersHorizontal } from 'lucide-react'

import { PageHeader } from '#/components/page-header'
import { useTranslator } from '#/lib/i18n'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import { SectionTabs, type SectionTab } from '../../components/section-tabs'
import { InstanceSettingsProvider } from './instance-settings-context'

type SettingsPath =
  | '/settings'
  | '/settings/protocol'
  | '/settings/authentication'
  | '/settings/session'

const tabs: ReadonlyArray<SectionTab<SettingsPath>> = [
  { to: '/settings', label: 'settingsTabGeneral', icon: SlidersHorizontal },
  { to: '/settings/protocol', label: 'settingsTabProtocol', icon: Globe },
  {
    to: '/settings/authentication',
    label: 'settingsTabAuthentication',
    icon: ShieldCheck,
  },
  { to: '/settings/session', label: 'settingsTabSession', icon: Clock },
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
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  return (
    <>
      <PageHeader title={t('settingsTitle')} description={t('settingsDescription')} />
      <SectionTabs label={t('settingsTabs')} tabs={tabs} pathname={pathname} />
      {/* While permissions load, the routed page shows its own skeleton. */}
      <ConsoleWorkspaceGate loading={<Outlet />}>
        <Outlet />
      </ConsoleWorkspaceGate>
    </>
  )
}
