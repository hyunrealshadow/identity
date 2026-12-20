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
    constructor(
      message: string,
      readonly status: number,
      readonly code?: number,
      readonly fields: Array<{ field: string; code: number; message: string }> = [],
    ) {
      super(message)
    }
  },
  errorMessage: vi.fn(() => 'error'),
  identityInternalJson: mocks.identityInternalJson,
}))

vi.mock('#/lib/installation-status.server', () => ({
  markInstallationComplete: mocks.markInstallationComplete,
}))

import { IdentityApiError } from '#/lib/identity.server'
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

describe('submitInstallPost field errors', () => {
  afterEach(() => {
    vi.clearAllMocks()
  })

  it('shows Identity field errors under the form fields that caused them', async () => {
    mocks.identityInternalJson.mockRejectedValue(
      new IdentityApiError('Check the form', 400, 10002, [
        { field: 'applicationUrl', code: 13004, message: 'Enter an HTTPS address' },
        { field: 'signingAlgorithm', code: 13013, message: 'Choose a token signing algorithm.' },
        { field: 'username', code: 13001, message: 'Enter a username' },
      ]),
    )
    const body = installFormBody(CSRF_TOKEN)
    body.delete('signing_algorithm')
    body.delete('key_algorithm')
    const response = await submitInstallPost(
      new Request('https://login.example.com/install', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://login.example.com',
          cookie: `identity.install.csrf=${CSRF_TOKEN}`,
        },
        body,
      }),
    )
    expect(response.status).toBe(303)
    const flash = response.headers
      .getSetCookie()
      .map((cookie) => cookie.split(';')[0])
      .find((cookie) => cookie.includes('install'))
    const value = JSON.parse(decodeURIComponent(flash!.slice(flash!.indexOf('=') + 1)))
    expect(value.fields).toEqual({
      application_url: 'Enter an HTTPS address',
      signing_algorithm: 'Choose a token signing algorithm.',
      username: 'Enter a username',
    })
  })
})
