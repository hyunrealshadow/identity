import { describe, expect, it } from 'vitest'

import { GraphqlRequestError } from '#/lib/graphql.server'
import {
  accountReauthenticationReturnTo,
  requiresAccountReauthentication,
} from '#/modules/account/lib/account-reauth'

describe('account reauthentication', () => {
  it('does not turn a permission denial into an authentication challenge', () => {
    for (const requiredScope of ['self.write', 'self.password.change']) {
      expect(requiresAccountReauthentication(new GraphqlRequestError([{
        message: 'insufficient scope', extensions: { kind: 'forbidden', challenge: { error: 'insufficient_scope', scopes: [requiredScope] } },
      }]))).toBe(false)
    }
    expect(requiresAccountReauthentication(new GraphqlRequestError([{
      message: 'recent authentication required', extensions: { kind: 'unauthorized', challenge: { error: 'insufficient_user_authentication' } },
    }], { acrValues: 'aal2', maxAge: 300 }))).toBe(true)
  })

  it('returns to the page that reopens the dialog the action belongs to', () => {
    expect(accountReauthenticationReturnTo('prepare-update-username')).toBe('/account/identifiers?resume=update-username')
    expect(accountReauthenticationReturnTo('update-email')).toBe('/account/identifiers?resume=update-email')
    expect(accountReauthenticationReturnTo('begin-totp')).toBe('/account/security?resume=mfa-setup')
    expect(accountReauthenticationReturnTo('confirm-totp')).toBe('/account/security?resume=mfa-setup')
    expect(accountReauthenticationReturnTo('passkey-finish')).toBe('/account/security?resume=passkeys')
    expect(accountReauthenticationReturnTo('revoke-session')).toBe('/account/sessions')
  })
})
