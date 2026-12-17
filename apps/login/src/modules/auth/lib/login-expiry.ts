import type { LoginStatusResponse } from '#/lib/identity-types'

/** How a sign-in that ran out of time can go on. */
export interface LoginExpiry {
  /** The authorization request is still open, so the sign-in can restart here. */
  restartAvailable: boolean
  /** Where to start over once the authorization request is gone as well. */
  signInAgainUri?: string
}

export function loginExpiry(status: LoginStatusResponse): LoginExpiry | undefined {
  if (status.status !== 'expired') return undefined
  return {
    restartAvailable: status.restart_available,
    signInAgainUri: status.sign_in_again_uri,
  }
}
