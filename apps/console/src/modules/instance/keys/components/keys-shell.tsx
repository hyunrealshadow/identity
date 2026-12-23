import { Outlet, useRouterState } from '@tanstack/react-router'
import { FileLock2, KeyRound, LockKeyhole, VenetianMask } from 'lucide-react'

import { PageHeader } from '#/components/page-header'
import { ConsoleWorkspaceGate } from '#/components/workspace-gate'
import { useTranslator } from '#/lib/i18n'
import { SectionTabs, type SectionTab } from '../../components/section-tabs'

export type KeysPath =
  | '/keys/signing'
  | '/keys/request-encryption'
  | '/keys/data-protection'
  | '/keys/pseudonymization'

const tabs: ReadonlyArray<SectionTab<KeysPath>> = [
  { to: '/keys/signing', label: 'keysTabSigning', icon: KeyRound },
  { to: '/keys/request-encryption', label: 'keysTabRequestEncryption', icon: FileLock2 },
  { to: '/keys/data-protection', label: 'keysTabDataProtection', icon: LockKeyhole },
  { to: '/keys/pseudonymization', label: 'keysTabPseudonymization', icon: VenetianMask },
]

/** The instance's keys, one tab for each use. */
export function KeysShell() {
  const t = useTranslator()
  const pathname = useRouterState({ select: (state) => state.location.pathname })
  return (
    <>
      <PageHeader title={t('keysTitle')} description={t('keysDescription')} />
      <SectionTabs label={t('keysTabs')} tabs={tabs} pathname={pathname} />
      {/* While permissions load, the routed page shows its own skeleton. */}
      <ConsoleWorkspaceGate loading={<Outlet />}>
        <Outlet />
      </ConsoleWorkspaceGate>
    </>
  )
}
