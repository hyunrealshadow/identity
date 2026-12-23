import { Badge } from '@unrealshadow/ui-kit/components/badge'

import type { KeyStatus, KeyUse } from '#/generated/graphql'
import { useTranslator, type MessageKey } from '#/lib/i18n'

const STATUS: Record<KeyStatus, { label: MessageKey; className?: string }> = {
  ACTIVE: { label: 'keysStatusActive', className: 'text-success' },
  RETIRED: { label: 'keysStatusRetired', className: 'text-primary' },
  EXPIRED: { label: 'keysStatusExpired', className: 'text-warning' },
  REVOKED: { label: 'keysStatusRevoked', className: 'text-destructive' },
}

/**
 * The key's lifecycle state. The active signing key in use signs for clients
 * that ask for no particular algorithm, so it reads "default"; the data
 * protection or pseudonymization key in use reads "currently used". Clients choose among all active
 * request encryption keys, so those read "active".
 */
export function KeyStatusChip({
  use,
  status,
  inUse,
}: {
  use: KeyUse
  status: KeyStatus
  inUse: boolean
}) {
  const t = useTranslator()
  const entry = STATUS[status]
  const label =
    status === 'ACTIVE' && inUse && use !== 'REQUEST_ENCRYPTION'
      ? use === 'SIGNING'
        ? 'keysStatusDefault'
        : 'keysStatusInUse'
      : entry.label
  return (
    <Badge variant="secondary" className={entry.className}>
      {t(label)}
    </Badge>
  )
}
