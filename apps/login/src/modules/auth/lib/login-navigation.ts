const loginMethods = {
  password: 'password',
  passkey: 'passkey',
  otp: 'otp',
  'recovery-code': 'recovery_code',
  email: 'email_otp',
} as const

export type LoginCredentialType = (typeof loginMethods)[keyof typeof loginMethods]

export function loginCredentialType(method: string): LoginCredentialType | undefined {
  return Object.hasOwn(loginMethods, method)
    ? loginMethods[method as keyof typeof loginMethods]
    : undefined
}

export function loginMethodPath(credentialType: string) {
  const method = Object.entries(loginMethods).find(([, type]) => type === credentialType)?.[0]
  if (!method) throw new Error(`Unsupported login method: ${credentialType}`)
  return `/login/${method}`
}

export function loginChallengeDestination(
  loginId: string,
  credentialType: string,
  uiLocales?: string,
  restart?: 'required' | 'unavailable',
) {
  const search = new URLSearchParams({
    login_id: loginId,
  })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (restart) search.set('restart', restart)
  return `${loginMethodPath(credentialType)}?${search}`
}

export const loginPasswordResetPath = '/login/reset-password'

/** The page that emails a reset link for a forgotten password, or sets the
    new password when `token` is the link's. */
export function loginPasswordResetDestination(
  loginId: string,
  uiLocales?: string,
  options: { token?: string; restart?: 'required' | 'unavailable' } = {},
) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (options.token) search.set('token', options.token)
  if (options.restart) search.set('restart', options.restart)
  return `${loginPasswordResetPath}?${search}`
}

export const loginRegisterPath = '/login/register'

/** The page that emails a link for creating an account, or creates it when
    `token` is the link's. */
export function loginRegisterDestination(
  loginId: string,
  uiLocales?: string,
  options: { token?: string; restart?: 'required' | 'unavailable' } = {},
) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (options.token) search.set('token', options.token)
  if (options.restart) search.set('restart', options.restart)
  return `${loginRegisterPath}?${search}`
}

export const loginPasswordChangePath = '/login/change-password'

/** The step where a sign-in replaces the password its account must change. */
export function loginPasswordChangeDestination(
  loginId: string,
  uiLocales?: string,
  restart?: 'required' | 'unavailable',
) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (restart) search.set('restart', restart)
  return `${loginPasswordChangePath}?${search}`
}

export const loginMfaSetupPath = '/login/mfa-setup'
export const loginPasskeySetupPath = '/login/passkey-setup'
/** Where the user chooses which second factor to add. */
export const loginMfaMethodPath = '/login/mfa-method'

/**
 * The enrollment step of a `phr` sign-in whose account has no usable passkey:
 * save the recovery codes, create a passkey on this device, then sign in
 * with it.
 */
export function loginPasskeySetupDestination(
  loginId: string,
  uiLocales?: string,
  restart?: 'required' | 'unavailable',
) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (restart) search.set('restart', restart)
  return `${loginPasskeySetupPath}?${search}`
}

/** The page where the user chooses which second factor to add. */
export function loginMfaMethodDestination(loginId: string, uiLocales?: string) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  return `${loginMfaMethodPath}?${search}`
}

/**
 * The enrollment page for the credentials the sign-in lets the user add: the
 * choice when there are several, otherwise the only one's setup.
 */
export function loginEnrollmentDestination(
  loginId: string,
  enrollmentMethods: ReadonlyArray<string> | undefined,
  uiLocales?: string,
) {
  const methods = enrollmentMethods ?? []
  if (methods.length > 1) return loginMfaMethodDestination(loginId, uiLocales)
  return methods[0] === 'passkey'
    ? loginPasskeySetupDestination(loginId, uiLocales)
    : loginMfaSetupDestination(loginId, uiLocales)
}

/**
 * The enrollment step of an `aal2` sign-in whose account has no second factor:
 * save the recovery codes, add the account to an authenticator, then verify.
 * `recoverySaved` identifies the pending enrollment whose recovery codes the
 * user already saved; `step` selects the verification screen after it.
 */
export function loginMfaSetupDestination(
  loginId: string,
  uiLocales?: string,
  restart?: 'required' | 'unavailable',
  recoverySaved?: string,
  step?: 'verify',
) {
  const search = new URLSearchParams({ login_id: loginId })
  if (uiLocales) search.set('ui_locales', uiLocales)
  if (restart) search.set('restart', restart)
  if (recoverySaved) search.set('recovery_saved', recoverySaved)
  if (step) search.set('step', step)
  return `${loginMfaSetupPath}?${search}`
}
