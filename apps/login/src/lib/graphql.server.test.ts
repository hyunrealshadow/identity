import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { AccountSessionExpiredError, GraphqlRequestError, identityGraphql, parseStepUpChallenge, preflightIdentityGraphql, accountAccessContext } from './graphql.server'

const mocks = vi.hoisted(() => ({
  accessToken: vi.fn(),
  clearAuthorizationCookie: vi.fn(),
  elevatedAccessToken: vi.fn(),
  forwardRequestContext: vi.fn((headers: Headers) => headers),
}))

vi.mock('./oauth.server', () => ({
  accessToken: mocks.accessToken,
  clearAuthorizationCookie: mocks.clearAuthorizationCookie,
  elevatedAccessToken: mocks.elevatedAccessToken,
}))

vi.mock('./request-context.server', () => ({
  forwardRequestContext: mocks.forwardRequestContext,
}))

vi.mock('./i18n.server', () => ({ requestLocale: () => 'zh-CN' }))

/** A grant no local check turns away, so the request reaches the endpoint. */
function grant(token: string) {
  return {
    token,
    claims: {
      sub: 'user',
      scope: 'self.read self.write self.password.change',
      acr: 'aal2',
      auth_time: Math.floor(Date.now() / 1000),
    },
  }
}

beforeEach(() => {
  delete process.env.IDENTITY_BACKCHANNEL_API_URL
  delete process.env.IDENTITY_BACKCHANNEL_GRAPHQL_URL
  delete process.env.IDENTITY_BACKCHANNEL_ALLOW_HTTP
  mocks.accessToken.mockResolvedValue(grant('access-token'))
  mocks.elevatedAccessToken.mockResolvedValue(undefined)
  mocks.clearAuthorizationCookie.mockResolvedValue(undefined)
})

afterEach(() => {
  delete process.env.IDENTITY_BACKCHANNEL_API_URL
  delete process.env.IDENTITY_BACKCHANNEL_GRAPHQL_URL
  delete process.env.IDENTITY_BACKCHANNEL_ALLOW_HTTP
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

describe('parseStepUpChallenge', () => {
  it('reads RFC 9470 authentication requirements', () => {
    expect(
      parseStepUpChallenge(
        'Bearer realm="graphql", error="insufficient_user_authentication", acr_values="aal2", max_age="3600"',
      ),
    ).toEqual({
      acrValues: 'aal2',
      maxAge: 3600,
    })
    expect(
      parseStepUpChallenge(
        'bearer error=insufficient_user_authentication, acr_values=aal2, max_age=60',
      ),
    ).toEqual({
      acrValues: 'aal2',
      maxAge: 60,
    })
  })

  it('ignores ordinary invalid-token challenges', () => {
    expect(
      parseStepUpChallenge('Bearer error="invalid_token"'),
    ).toBeUndefined()
  })
})

describe('identityGraphql', () => {
  function token(scopes: string, acr = 'aal2', age = 0) {
    return {
      token: `opaque-${acr}-${age}`,
      claims: { sub: 'user', scope: scopes, acr, auth_time: Math.floor(Date.now() / 1000) - age },
    }
  }

  it('exports only safe claims for the browser using the same token selection', async () => {
    const standard = token('self.read self.write', 'aal1', 400)
    const elevated = token('self.read self.write self.password.change', 'aal2', 20)
    mocks.accessToken.mockResolvedValue(standard)
    mocks.elevatedAccessToken.mockResolvedValue(elevated)
    const context = await accountAccessContext(true)
    expect(context.default).toMatchObject({ scopes: ['self.read', 'self.write'], acr: 'aal1', user: true, mfaEnabled: true })
    expect(context.elevated).toMatchObject({ scopes: ['self.read', 'self.write', 'self.password.change'], acr: 'aal2' })
    expect(JSON.stringify(context)).not.toContain(standard.token)
    expect(JSON.stringify(context)).not.toContain(elevated.token)
    expect(Object.keys(context.default!)).toEqual(['scopes', 'acr', 'authTime', 'user', 'mfaEnabled'])
  })

  it('blocks a missing directive scope locally with a translated denial', async () => {
    mocks.accessToken.mockResolvedValue(token('self.read'))
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await expect(identityGraphql('mutation { updateProfile(input: {}) { user { id } } }')).rejects.toMatchObject({
      errors: [{ message: '没有执行此操作的权限', extensions: { kind: 'forbidden', challenge: { error: 'insufficient_scope', scopes: ['self.write'] } } }],
    })
    expect(fetch).not.toHaveBeenCalled()
    expect(mocks.clearAuthorizationCookie).not.toHaveBeenCalled()
  })

  it('prechecks a form-opening operation without submitting the mutation', async () => {
    mocks.accessToken.mockResolvedValue(token('self.password.change', 'aal2', 100))
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await preflightIdentityGraphql('mutation Change($input: ChangePasswordInput!) { changePassword(input: $input) { changed } }')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('falls back to the account token when the step-up token was minted for another purpose', async () => {
    // An MFA step-up stores an aal2 token scoped for the profile only; the
    // password operation needs its own scope and a fresh aal2 step-up.
    mocks.accessToken.mockResolvedValue(token('self.read self.password.change', 'aal1', 10))
    mocks.elevatedAccessToken.mockResolvedValue(token('self.read self.write', 'aal2', 10))
    const fetch = vi.fn().mockResolvedValue(jsonResponse({ data: { security: { mfaEnabled: true } } }))
    vi.stubGlobal('fetch', fetch)
    await expect(preflightIdentityGraphql(
      'mutation Change($input: ChangePasswordInput!) { changePassword(input: $input) { changed } }',
      undefined,
      { authorization: 'elevated' },
    )).rejects.toMatchObject({
      challenge: { acrValues: 'aal2', maxAge: 3600 },
      errors: [{ extensions: { challenge: { error: 'insufficient_user_authentication' } } }],
    })
    expect(fetch).toHaveBeenCalledOnce()
  })

  it.each([
    ['does not cover the operation', token('self.read self.write', 'aal2', 10)],
    ['is staler than the ordinary sign-in', token('self.read self.write self.password.change', 'aal2', 4000)],
  ])('submits with the account token when the step-up token %s', async (_, elevated) => {
    mocks.accessToken.mockResolvedValue(token('self.read self.password.change', 'aal2', 5))
    mocks.elevatedAccessToken.mockResolvedValue(elevated)
    const fetch = vi.fn(async (_url: URL, _init: RequestInit) =>
      jsonResponse({ data: { security: { mfaEnabled: true }, changePassword: { changed: true } } }))
    vi.stubGlobal('fetch', fetch)
    await identityGraphql(
      'mutation Change($input: ChangePasswordInput!) { changePassword(input: $input) { changed } }',
      undefined,
      { authorization: 'elevated' },
    )
    // Decided before the write: it is sent once, with the token that qualifies.
    const writes = fetch.mock.calls.map(([, init]) => init)
      .filter((init) => String(init.body).includes('mutation'))
    expect(writes).toHaveLength(1)
    expect(new Headers(writes[0].headers).get('authorization')).toBe('Bearer opaque-aal2-5')
  })

  it('still denies an operation neither token can reach', async () => {
    mocks.accessToken.mockResolvedValue(token('self.read', 'aal2', 10))
    mocks.elevatedAccessToken.mockResolvedValue(token('self.read self.write', 'aal2', 10))
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await expect(preflightIdentityGraphql(
      'mutation Change($input: ChangePasswordInput!) { changePassword(input: $input) { changed } }',
      undefined,
      { authorization: 'elevated' },
    )).rejects.toMatchObject({
      errors: [{ message: '没有执行此操作的权限', extensions: { kind: 'forbidden', challenge: { error: 'insufficient_scope' } } }],
    })
    expect(fetch).not.toHaveBeenCalled()
  })

  it('prechecks schema freshness before submitting an account write', async () => {
    mocks.accessToken.mockResolvedValue(token('self.write', 'aal1', 301))
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    await expect(identityGraphql('mutation { updateUsername(input: {username: "new-name"}) { user { id } } }')).rejects.toMatchObject({
      challenge: { maxAge: 300 },
      errors: [{ extensions: { challenge: { error: 'insufficient_user_authentication' } } }],
    })
    expect(fetch).not.toHaveBeenCalled()
  })

  it('resolves the schema account-factor condition without submitting the write', async () => {
    mocks.accessToken.mockResolvedValue(token('self.read self.write', 'aal1', 0))
    const fetch = vi.fn().mockResolvedValue(jsonResponse({ data: { security: { mfaEnabled: true } } }))
    vi.stubGlobal('fetch', fetch)
    await expect(identityGraphql('mutation { beginTotpEnrollment { clientMutationId } }')).rejects.toMatchObject({
      challenge: { acrValues: 'aal2', maxAge: 3600 },
    })
    expect(fetch).toHaveBeenCalledOnce()
    expect(JSON.parse((fetch.mock.calls[0]?.[1] as RequestInit).body as string).query).toContain('security { mfaEnabled }')
  })

  it('permits a fresh AAL2 security write without another factors query', async () => {
    mocks.accessToken.mockResolvedValue(token('self.read self.write', 'aal2', 100))
    const fetch = vi.fn().mockResolvedValue(jsonResponse({ data: { prepareMfaManagement: true } }))
    vi.stubGlobal('fetch', fetch)
    await expect(identityGraphql('mutation { prepareMfaManagement }')).resolves.toEqual({ prepareMfaManagement: true })
    expect(fetch).toHaveBeenCalledOnce()
  })

  it('prioritizes a missing permission over stale authentication', async () => {
    mocks.accessToken.mockResolvedValue(token('self.read', 'aal1', 1000))
    vi.stubGlobal('fetch', vi.fn())
    try {
      await identityGraphql('mutation { updateUsername(input: {username: "new-name"}) { user { id } } }')
      expect.fail('expected denial')
    } catch (error) {
      expect(error).toBeInstanceOf(GraphqlRequestError)
      expect((error as GraphqlRequestError).challenge).toBeUndefined()
    }
    expect(fetch).not.toHaveBeenCalled()
  })

  it('uses the dedicated internal GraphQL endpoint', async () => {
    process.env.IDENTITY_BACKCHANNEL_GRAPHQL_URL =
      'http://identity-server:5152'
    process.env.IDENTITY_BACKCHANNEL_ALLOW_HTTP = 'true'
    const fetch = vi
      .fn()
      .mockResolvedValue(jsonResponse({ data: { account: true } }))
    vi.stubGlobal('fetch', fetch)

    await identityGraphql('query Account { account { id } }')

    expect(fetch.mock.calls[0]?.[0]).toEqual(
      new URL('http://identity-server:5152/graphql'),
    )
  })

  it('prefers a valid elevated token for elevated account mutations', async () => {
    mocks.elevatedAccessToken.mockResolvedValue(grant('elevated-token'))
    const fetch = vi.fn().mockResolvedValue(jsonResponse({ data: { changed: true } }))
    vi.stubGlobal('fetch', fetch)

    await expect(identityGraphql<{ changed: boolean }>(
      'mutation ChangePassword { changePassword { changed } }',
      undefined,
      { authorization: 'elevated' },
    )).resolves.toEqual({ changed: true })

    const request = fetch.mock.calls[0]?.[1] as RequestInit
    expect(new Headers(request.headers).get('authorization')).toBe('Bearer elevated-token')
    expect(mocks.accessToken).not.toHaveBeenCalled()
  })

  it('falls back to the ordinary token when no elevated token is available', async () => {
    const fetch = vi.fn().mockResolvedValue(jsonResponse({ data: { changed: true } }))
    vi.stubGlobal('fetch', fetch)

    await identityGraphql('mutation Update { updateProfile { clientMutationId } }', undefined, {
      authorization: 'elevated',
    })

    expect(mocks.accessToken).toHaveBeenCalledOnce()
    const request = fetch.mock.calls[0]?.[1] as RequestInit
    expect(new Headers(request.headers).get('authorization')).toBe('Bearer access-token')
  })

  it('exposes RFC 9470 requirements without clearing the current login', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(
      { errors: [{ message: 'recent authentication is required' }] },
      401,
      { 'www-authenticate': 'Bearer error="insufficient_user_authentication", acr_values="aal2", max_age="3600"' },
    )))

    const error = await identityGraphql('mutation Sensitive { disableTotp { changed } }')
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(GraphqlRequestError)
    expect((error as GraphqlRequestError).challenge).toEqual({
      acrValues: 'aal2',
      maxAge: 3600,
    })
    expect(mocks.clearAuthorizationCookie).not.toHaveBeenCalled()
  })

  it('clears the authorization cookie for an ordinary unauthorized response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse(
      { errors: [{ message: 'invalid token' }] },
      401,
      { 'www-authenticate': 'Bearer error="invalid_token"' },
    )))

    await expect(identityGraphql('query Account { account { id } }')).resolves.toBeUndefined()
    expect(mocks.clearAuthorizationCookie).toHaveBeenCalledOnce()
  })

  it('rejects successful HTTP responses that contain GraphQL errors', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({
      errors: [{ message: 'validation failed', extensions: { kind: 'validation' } }],
    })))

    await expect(identityGraphql('mutation Invalid { updateProfile { clientMutationId } }'))
      .rejects.toMatchObject({ message: 'validation failed' })
  })

  it('extracts step-up challenge from GraphQL error extensions', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(jsonResponse({
      errors: [{
        message: 'step up required',
        extensions: {
          kind: 'unauthorized',
          challenge: {
            error: 'insufficient_user_authentication',
            acrValues: 'aal2',
            maxAge: 300,
          },
        },
      }],
    })))

    const error = await identityGraphql('mutation Sensitive { disableTotp { changed } }')
      .catch((caught: unknown) => caught)

    expect(error).toBeInstanceOf(GraphqlRequestError)
    expect((error as GraphqlRequestError).challenge).toEqual({
      acrValues: 'aal2',
      maxAge: 300,
    })
  })

  it('returns localized temporary error on non-JSON HTTP error responses', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('<html>Bad Gateway</html>', {
      status: 502,
      headers: { 'content-type': 'text/html' },
    })))

    await expect(identityGraphql('query Account { account { id } }'))
      .rejects.toMatchObject({ message: '请求暂时无法完成，请稍后重试' })
  })
})

function jsonResponse(
  payload: unknown,
  status = 200,
  headers?: HeadersInit,
) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
}

it('requires ordinary sign-in when a form preflight has no usable token', async () => {
  mocks.accessToken.mockResolvedValue(undefined)
  const fetch = vi.fn()
  vi.stubGlobal('fetch', fetch)
  await expect(preflightIdentityGraphql('mutation { prepareMfaManagement }')).rejects.toBeInstanceOf(AccountSessionExpiredError)
  expect(fetch).not.toHaveBeenCalled()
})
