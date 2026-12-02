import { beforeEach, expect, it, vi } from 'vitest'
import {
  identityJson,
  IdentityApiError,
  UpstreamTransportError,
} from '#/lib/identity.server'
import { submitLoginMethod } from '#/modules/auth/lib/login-method.server'

vi.mock('#/lib/identity.server', async (original) => ({
  ...await original<typeof import('#/lib/identity.server')>(),
  identityJson: vi.fn(),
}))
beforeEach(() => { vi.mocked(identityJson).mockReset() })

function submit(method: string, values: Record<string, string>, enhanced = false) {
  return submitLoginMethod(new Request(`https://login.example.com/login/${method}`, {
      method: 'POST',
      body: new URLSearchParams({ login_id: 'login', csrf_token: 'csrf', ui_locales: 'zh-CN', ...values }),
      headers: enhanced ? { 'x-enhanced-form': '1' } : undefined,
    }), method)
}

it('takes the credential type from the route instead of a conflicting form value', async () => {
  vi.mocked(identityJson).mockResolvedValue({ status: 'authenticated', continue_uri: '/oauth2/continue' })
  const response = await submit('otp', { credential_type: 'password', totp: '123456' })
  expect(identityJson).toHaveBeenCalledWith('/api/auth/login/challenge', expect.objectContaining({
    body: { id: 'login', credential_type: 'otp', credential: '123456' },
  }))
  expect(response.headers.get('location')).toBe('/oauth2/continue?ui_locales=zh-CN')
})

it.each([false, true])('preserves the recovery-code path and locale after an invalid credential (enhanced=%s)', async (enhanced) => {
  vi.mocked(identityJson).mockRejectedValue(new IdentityApiError('Invalid code', 401, 11001))
  const response = await submit('recovery-code', { credential: 'bad-code' }, enhanced)
  const destination = enhanced ? (await response.json()).redirect : response.headers.get('location')
  expect(destination).toBe('/login/recovery-code?login_id=login&ui_locales=zh-CN')
  expect(response.headers.get('set-cookie')).toContain('Path=/login/recovery-code;')
})

it('navigates to the preferred MFA path after password verification', async () => {
  vi.mocked(identityJson).mockResolvedValue({ status: 'mfa_required', preferred_credential_type: 'passkey' })
  const response = await submit('password', { credential: 'password' })
  expect(response.headers.get('location')).toBe('/login/passkey?login_id=login&ui_locales=zh-CN')
})

it('sends an AAL2 sign-in without a second factor to authenticator setup', async () => {
  vi.mocked(identityJson).mockResolvedValue({
    status: 'mfa_enrollment_required',
    enrollment_methods: ['otp'],
  })
  const response = await submit('password', { credential: 'password' })
  expect(response.headers.get('location')).toBe('/login/mfa-setup?login_id=login&ui_locales=zh-CN')
})

it('lets an AAL2 sign-in choose which second factor to add', async () => {
  vi.mocked(identityJson).mockResolvedValue({
    status: 'mfa_enrollment_required',
    enrollment_methods: ['passkey', 'otp'],
  })
  const response = await submit('password', { credential: 'password' })
  expect(response.headers.get('location')).toBe('/login/mfa-method?login_id=login&ui_locales=zh-CN')
})

it('sends a phr sign-in straight to passkey setup', async () => {
  vi.mocked(identityJson).mockResolvedValue({
    status: 'mfa_enrollment_required',
    enrollment_methods: ['passkey'],
  })
  const response = await submit('password', { credential: 'password' })
  expect(response.headers.get('location')).toBe('/login/passkey-setup?login_id=login&ui_locales=zh-CN')
})

it('keeps the current method when an expired login needs restarting', async () => {
  vi.mocked(identityJson).mockRejectedValue(new IdentityApiError('Expired', 400, 11004))
  const response = await submit('otp', { totp: '123456' })
  expect(response.headers.get('location')).toBe('/login/otp?login_id=login&ui_locales=zh-CN&restart=required')
})

it('keeps transport details out of the localized submit failure', async () => {
  vi.mocked(identityJson).mockRejectedValue(
    new UpstreamTransportError(new TypeError('fetch failed')),
  )
  const response = await submit('recovery-code', { credential: 'bad-code' })
  const cookie = response.headers.get('set-cookie') ?? ''
  const encoded = cookie.slice(cookie.indexOf('=') + 1, cookie.indexOf(';'))
  const flash = JSON.parse(decodeURIComponent(encoded)) as { message: string }

  expect(flash.message).toBe('请求暂时无法完成，请稍后重试')
  expect(cookie).not.toContain('fetch failed')
})

it('rejects an unknown method before calling the identity API', async () => {
  const response = await submit('unknown', { credential: 'password' })
  expect(response.status).toBe(404)
  expect(identityJson).not.toHaveBeenCalled()
})
