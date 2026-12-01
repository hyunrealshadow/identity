import { afterEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  identityInternalJson: vi.fn(),
  markInstallationComplete: vi.fn(),
}))

vi.mock('@tanstack/react-start/server', () => ({
  deleteCookie: vi.fn(),
  getCookie: vi.fn(),
  getRequest: vi.fn(),
  setCookie: vi.fn(),
  getRequestHeader: vi.fn(),
}))

vi.mock('#/lib/identity.server', () => ({
  IdentityApiError: class IdentityApiError extends Error {
    fields: Array<{ field: string; message: string }> = []
  },
  errorMessage: vi.fn(() => 'error'),
  identityInternalJson: mocks.identityInternalJson,
}))

vi.mock('#/lib/installation-status.server', () => ({
  markInstallationComplete: mocks.markInstallationComplete,
}))

import { submitInstallPost } from './install-route.server'

const CSRF_TOKEN = 'abcdefghijklmnopqrstuvwxyz0123456789ABCD'

function installFormBody(csrfToken?: string) {
  const params = new URLSearchParams({
    domain: 'https://id.example.com',
    application_url: 'https://login.example.com',
    console_url: 'https://login.example.com/console',
    username: 'admin',
    email: 'admin@example.com',
    password: 'StrongPassword123!',
    confirm_password: 'StrongPassword123!',
    signing_algorithm: 'ES256',
    key_algorithm: 'ECDSA_P256',
  })
  if (csrfToken !== undefined) {
    params.set('csrf_token', csrfToken)
  }
  return params
}

describe('submitInstallPost CSRF and Origin protection', () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  it('rejects requests missing the CSRF cookie or form token', async () => {
    const response = await submitInstallPost(
      new Request('https://login.example.com/install', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://login.example.com',
        },
        body: installFormBody(CSRF_TOKEN),
      }),
    )
    expect(response.status).toBe(403)
    expect(mocks.identityInternalJson).not.toHaveBeenCalled()
  })

  it('rejects requests with mismatched CSRF tokens', async () => {
    const response = await submitInstallPost(
      new Request('https://login.example.com/install', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://login.example.com',
          cookie: `identity.install.csrf=${CSRF_TOKEN}`,
        },
        body: installFormBody('wrongtoken012345678901234567890123456789'),
      }),
    )
    expect(response.status).toBe(403)
    expect(mocks.identityInternalJson).not.toHaveBeenCalled()
  })

  it('rejects cross-origin POSTs even with a matching CSRF pair', async () => {
    const response = await submitInstallPost(
      new Request('https://login.example.com/install', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://evil.example',
          cookie: `identity.install.csrf=${CSRF_TOKEN}`,
        },
        body: installFormBody(CSRF_TOKEN),
      }),
    )
    expect(response.status).toBe(403)
    expect(mocks.identityInternalJson).not.toHaveBeenCalled()
  })

  it('accepts same-origin POSTs with a matching CSRF cookie and field', async () => {
    mocks.identityInternalJson.mockResolvedValue({ status: 'installed' })
    const response = await submitInstallPost(
      new Request('https://login.example.com/install', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://login.example.com',
          cookie: `identity.install.csrf=${CSRF_TOKEN}`,
        },
        body: installFormBody(CSRF_TOKEN),
      }),
    )
    expect(response.status).toBe(303)
    expect(mocks.identityInternalJson).toHaveBeenCalledTimes(1)
    expect(mocks.markInstallationComplete).toHaveBeenCalledTimes(1)
  })
})
