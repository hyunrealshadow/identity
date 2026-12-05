import type { ClientAdvancedDraft } from './advanced-form'
import type { ClientSettingsDraft } from './client-form'
import { uriLines } from './client-form'

export type ClientWithdrawal = 'none' | 'pending_flows' | 'all'

function sectorHost(uri: string): string | null {
  const trimmed = uri.trim()
  if (!trimmed) return null
  try {
    return new URL(trimmed).host
  } catch {
    return trimmed
  }
}

function redirectHosts(webUris: string, nativeUris: string): string[] {
  const hosts = new Set<string>()
  for (const line of [...uriLines(webUris), ...uriLines(nativeUris)]) {
    try {
      const host = new URL(line).host
      if (host) hosts.add(host)
    } catch {
      hosts.add(line)
    }
  }
  return [...hosts].sort()
}

function isSuperset(before: readonly string[], after: readonly string[]): boolean {
  const afterSet = new Set(after)
  return before.every((item) => afterSet.has(item))
}

function isSupersetOrUnrestricted(
  before: readonly string[],
  after: readonly string[],
): boolean {
  if (after.length === 0) return true
  if (before.length === 0) return false
  return isSuperset(before, after)
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index])
}

/**
 * Predict the backend withdrawal tier for a client settings/advanced edit so
 * the editor displays accurate pre-save warnings and post-save toast feedback.
 */
export function predictClientWithdrawal(
  initialSettings: ClientSettingsDraft,
  settings: ClientSettingsDraft,
  initialAdvanced: ClientAdvancedDraft,
  advanced: ClientAdvancedDraft,
): ClientWithdrawal {
  if (
    settings.allowPublicClientFlow !== initialSettings.allowPublicClientFlow ||
    settings.oauthVersion !== initialSettings.oauthVersion ||
    advanced.subjectType !== initialAdvanced.subjectType ||
    !arraysEqual(
      initialAdvanced.tokenEndpointAuthSigningAlgs,
      advanced.tokenEndpointAuthSigningAlgs,
    )
  ) {
    return 'all'
  }

  if (advanced.subjectType === 'PAIRWISE') {
    const beforeSector = sectorHost(initialAdvanced.sectorIdentifierUri)
    const afterSector = sectorHost(advanced.sectorIdentifierUri)
    if (beforeSector !== afterSector) {
      return 'all'
    }
    if (
      beforeSector === null &&
      afterSector === null &&
      !arraysEqual(
        redirectHosts(initialSettings.webRedirectUris, initialSettings.nativeRedirectUris),
        redirectHosts(settings.webRedirectUris, settings.nativeRedirectUris),
      )
    ) {
      return 'all'
    }
  }

  const tightenedPending =
    !isSuperset(uriLines(initialSettings.webRedirectUris), uriLines(settings.webRedirectUris)) ||
    !isSuperset(
      uriLines(initialSettings.nativeRedirectUris),
      uriLines(settings.nativeRedirectUris),
    ) ||
    !isSuperset(initialSettings.grantTypes, settings.grantTypes) ||
    settings.requirePushedAuthorizationRequests !==
      initialSettings.requirePushedAuthorizationRequests ||
    settings.skipConsent !== initialSettings.skipConsent ||
    !isSupersetOrUnrestricted(
      uriLines(initialAdvanced.requestUris),
      uriLines(advanced.requestUris),
    ) ||
    !isSupersetOrUnrestricted(
      initialAdvanced.requestObjectSigningAlgs,
      advanced.requestObjectSigningAlgs,
    ) ||
    !isSupersetOrUnrestricted(
      initialAdvanced.requestObjectEncryptionAlgs,
      advanced.requestObjectEncryptionAlgs,
    ) ||
    !isSupersetOrUnrestricted(
      initialAdvanced.requestObjectEncryptionEncs,
      advanced.requestObjectEncryptionEncs,
    ) ||
    advanced.defaultMaxAge.trim() !== initialAdvanced.defaultMaxAge.trim() ||
    advanced.requireAuthTime !== initialAdvanced.requireAuthTime ||
    !arraysEqual(initialAdvanced.defaultAcrValues, advanced.defaultAcrValues)

  return tightenedPending ? 'pending_flows' : 'none'
}
