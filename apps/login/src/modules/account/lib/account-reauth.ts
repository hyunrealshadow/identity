import type { GraphqlRequestError } from '#/lib/graphql.server'
import { preparedAccountAction } from './account-operations'

/**
 * Each account dialog that checks authentication freshness before it opens
 * has one resume key. Reauthentication returns to its page with
 * `?resume=<key>` and the dialog's step-up gate opens it again.
 */
export const ACCOUNT_RESUME_KEYS = {
  'prepare-manage-passkeys': 'passkeys',
  'passkey-prepare': 'passkeys',
  'passkey-begin': 'passkeys',
  'passkey-finish': 'passkeys',
  'passkey-delete': 'passkeys',
  'begin-totp': 'mfa-setup',
  'prepare-confirm-totp': 'mfa-setup',
  'confirm-totp': 'mfa-setup',
  'use-legacy-totp': 'mfa-setup',
  'prepare-disable-totp': 'disable-mfa',
  'disable-totp': 'disable-mfa',
  'prepare-regenerate-recovery-codes': 'recovery-codes',
  'regenerate-recovery-codes': 'recovery-codes',
  'prepare-change-password': 'change-password',
  'change-password': 'change-password',
  'prepare-update-username': 'update-username',
  'update-username': 'update-username',
  'prepare-update-email': 'update-email',
  'update-email': 'update-email',
} as const satisfies Record<string, string>

export function accountResumeKey(action: string): string | undefined {
  return Object.hasOwn(ACCOUNT_RESUME_KEYS, action)
    ? ACCOUNT_RESUME_KEYS[action as keyof typeof ACCOUNT_RESUME_KEYS]
    : undefined
}

export const PASSKEY_MANAGEMENT_CONTINUATION = accountReauthenticationReturnTo('prepare-manage-passkeys')
export const PASSWORD_CHANGE_CONTINUATION = accountReauthenticationReturnTo('prepare-change-password')

export function requiresAccountReauthentication(error: GraphqlRequestError) {
  return error.challenge !== undefined || error.errors.some(
    ({ extensions }) => extensions?.challenge?.error === 'insufficient_user_authentication',
  )
}

export function accountReauthenticationReturnTo(action: string) {
  const destination = accountActionDestination(action)
  const key = accountResumeKey(action)
  return key ? `${destination}?resume=${key}` : destination
}

export function accountActionDestination(input: string) {
  const action = preparedAccountAction(input) ?? input
  if (action.startsWith('revoke')) return '/account/sessions'
  if (action === 'update-profile') {
    return '/account/profile'
  }
  if (
    action === 'update-username' ||
    action === 'update-email' ||
    action === 'send-email-verification' ||
    action === 'cancel-email-verification'
  ) {
    return '/account/identifiers'
  }
  return '/account/security'
}
