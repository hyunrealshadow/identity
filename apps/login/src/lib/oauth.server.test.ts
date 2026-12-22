import { applyApplicationOrigins } from './application-origins.server'
import { afterEach, describe, expect, it, vi } from 'vitest'

const requestHeaders = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@tanstack/react-start/server', () => ({
  getRequestHeader: requestHeaders.get,
}))

import {
  callbackUrl,
  exchangeToken,
  OAuthTokenExchangeError,
  providerLogoutUrl,
  reauthenticationRequestParameters,
  reauthenticationScope,
  resolveAccountSelection,
  safeReturnTo,
} from './oauth.server'

afterEach(() => {
  requestHeaders.get.mockReset()
  delete process.env.IDENTITY_API_URL
  applyApplicationOrigins(undefined)
  delete process.env.IDENTITY_BACKCHANNEL_API_URL
  delete process.env.IDENTITY_BACKCHANNEL_ALLOW_HTTP
  vi.unstubAllGlobals()
})

describe('OAuth reauthentication scopes', () => {
  it('uses the broad account scope assigned to the built-in client', () => {
    expect(reauthenticationScope('account')).toBe('openid self.read self.write')
    expect(reauthenticationScope('mfa')).toBe('openid self.read self.write')
  })

  it('keeps password reauthentication scoped to password changes', () => {
    expect(reauthenticationScope('password')).toBe(
      'openid self.password.change',
    )
  })
})

describe('OAuth reauthentication request', () => {
  it('targets the current account without overriding RFC 9470 with prompt=login', () => {
    expect(
      reauthenticationRequestParameters('account', {
        loginHint: 'alice',
        acrValues: 'aal1',
        maxAge: 300,
      }),
    ).toEqual({
      loginHint: 'alice',
      acrValues: 'aal1',
      maxAge: 300,
    })
  })

  it('uses the purpose defaults when the challenge omits requirements', () => {
    expect(reauthenticationRequestParameters('mfa', {
      loginHint: 'alice',
    })).toEqual({
      loginHint: 'alice',
      acrValues: 'aal2',
      maxAge: 0,
    })
  })
})

describe('OAuth account selection', () => {
  it('enables selection only for an explicit normal sign-in', () => {
    expect(resolveAccountSelection('signin', true)).toBe(true)
    expect(resolveAccountSelection('signin', false)).toBe(false)
    expect(resolveAccountSelection('signin', undefined)).toBe(false)
  })

  it('never allows a reauthentication to switch the bound account', () => {
    expect(() => resolveAccountSelection('reauth', true)).toThrow(
      'Reauthentication cannot switch accounts',
    )
    expect(resolveAccountSelection('reauth', undefined)).toBe(false)
  })
})

describe('OAuth return locations', () => {
  it('uses the top-level frontend callback route', () => {
    expect(callbackUrl('https://identity.example/')).toBe(
      'https://identity.example/callback',
    )
  })

  it('preserves same-origin paths including query and fragment', () => {
    expect(safeReturnTo('/account/security?step=mfa#verify', '/account')).toBe(
      '/account/security?step=mfa#verify',
    )
  })

  it('rejects absolute and protocol-relative redirects', () => {
    expect(safeReturnTo('https://attacker.example', '/account')).toBe('/account')
    expect(safeReturnTo('//attacker.example/path', '/account')).toBe('/account')
    expect(safeReturnTo('/\\foo//evil.com', '/account')).toBe('/account')
    expect(safeReturnTo('/\t/foo//evil.com', '/account')).toBe('/account')
    expect(safeReturnTo('/%5cfoo//evil.com', '/account')).toBe('/account')
    expect(safeReturnTo('///evil.com', '/account')).toBe('/account')
  })

  it('uses the fallback for missing or invalid values', () => {
    expect(safeReturnTo(undefined, '/account')).toBe('/account')
    expect(safeReturnTo('account/security', '/account')).toBe('/account')
  })
})

describe('RP-initiated logout', () => {
  it('redirects the browser to the public Identity logout endpoint', () => {
    applyApplicationOrigins({ domain: 'https://id.example.com' })

    expect(
      providerLogoutUrl(
        'https://login.example.com',
        'client-id',
        'session-id',
      ).toString(),
    ).toBe(
      'https://id.example.com/openid/logout?client_id=client-id&post_logout_redirect_uri=https%3A%2F%2Flogin.example.com%2Flogout&logout_hint=session-id',
    )
  })

  it('still ends the provider session when the local session is unknown', () => {
    applyApplicationOrigins({ domain: 'https://id.example.com' })

    expect(
      providerLogoutUrl('https://login.example.com', 'client-id').toString(),
    ).toBe(
      'https://id.example.com/openid/logout?client_id=client-id&post_logout_redirect_uri=https%3A%2F%2Flogin.example.com%2Flogout',
    )
  })
})

describe('OAuth token exchange', () => {
  it('forwards Chinese locale to the token endpoint', async () => {
    requestHeaders.get.mockImplementation((name) =>
      name === 'accept-language' ? 'zh-CN,zh;q=0.9' : undefined,
    )
    const fetchMock = vi.fn(async (_input: unknown, _options?: RequestInit) => Response.json({
      access_token: 'access', expires_in: 3600,
    }))
    vi.stubGlobal('fetch', fetchMock)
    await exchangeToken(new URLSearchParams({ grant_type: 'authorization_code' }), 'client', 'secret')
    const options = fetchMock.mock.calls[0]?.[1]
    expect(new Headers(options?.headers).get('accept-language')).toBe('zh-CN,zh;q=0.9')
  })

  it('coalesces concurrent exchanges of the same one-time grant', async () => {
    process.env.IDENTITY_BACKCHANNEL_API_URL = 'http://identity-server:5150'
    process.env.IDENTITY_BACKCHANNEL_ALLOW_HTTP = 'true'
    let resolveFetch!: (response: Response) => void
    const response = new Promise<Response>((resolve) => {
      resolveFetch = resolve
    })
    const fetchMock = vi.fn<(input: unknown) => Promise<Response>>(() => response)
    vi.stubGlobal('fetch', fetchMock)
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'one-time-code',
    })

    const first = exchangeToken(body, 'client', 'secret')
    const second = exchangeToken(body, 'client', 'secret')
    resolveFetch(
      Response.json({ access_token: 'access', expires_in: 3600 }),
    )

    await expect(Promise.all([first, second])).resolves.toEqual([
      { access_token: 'access', expires_in: 3600 },
      { access_token: 'access', expires_in: 3600 },
    ])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(fetchMock.mock.calls[0]?.[0]).toEqual(
      new URL('http://identity-server:5150/oauth2/token'),
    )
  })

  it('includes and trims the RFC 6749 error description', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        Response.json(
          {
            error: 'invalid_grant ',
            error_description: 'Authorization code has already been used. ',
          },
          { status: 400 },
        ),
      ),
    )

    const exchange = exchangeToken(
      new URLSearchParams({
        grant_type: 'authorization_code',
        code: 'used-code',
      }),
      'client',
      'secret',
    )

    await expect(exchange).rejects.toThrow(
      'OAuth authorization_code exchange failed: invalid_grant: Authorization code has already been used.',
    )
    await expect(exchange).rejects.toMatchObject({
      name: 'OAuthTokenExchangeError',
      grantType: 'authorization_code',
      oauthError: 'invalid_grant',
      status: 400,
    } satisfies Partial<OAuthTokenExchangeError>)
  })
})
