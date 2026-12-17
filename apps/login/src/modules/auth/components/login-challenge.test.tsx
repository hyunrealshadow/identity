// @vitest-environment jsdom
import { act, cleanup, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import type { ComponentType, ReactNode } from 'react'
import type { LoginExpiry } from '#/modules/auth/lib/login-expiry'

const fixture = vi.hoisted(() => ({ method: 'passkey', preferred: 'passkey', status: 'identifier_verified', reauthentication: false, credentials: ['password', 'otp', 'passkey', 'recovery_code'], expired: undefined as LoginExpiry | undefined, error: undefined as string | undefined }))
vi.mock('@tanstack/react-router', async (original) => ({
  ...await original<typeof import('@tanstack/react-router')>(),
  createFileRoute: () => (options: unknown) => ({
    options,
    useSearch: () => ({}),
    useParams: () => ({ method: fixture.method }),
    useLoaderData: () => ({
      loginId: 'login', csrfToken: 'csrf', locale: 'en-US', uiLocales: 'en-US',
      error: fixture.error,
      expired: fixture.expired,
      status: { status: fixture.status, preferred_credential_type: fixture.preferred, credential_types: fixture.credentials, requires_reauthentication: fixture.reauthentication },
    }),
  }),
}))
vi.mock('#/components/auth-shell', () => ({ AuthShell: ({ title, description, children }: { title: string; description: string; children: ReactNode }) => <main><h1>{title}</h1><p>{description}</p>{children}</main> }))
vi.mock('#/modules/passkey/components/passkey-login', () => ({ PasskeyLogin: ({ primary }: { primary: boolean }) => <button data-primary={primary}>Passkey verification</button> }))

import { Route } from '#/routes/login.$method'
const Challenge = Route.options.component as ComponentType & { preload?: () => Promise<unknown> }
async function renderChallenge() {
  await Challenge.preload?.()
  let result: ReturnType<typeof render> | undefined
  await act(async () => { result = render(<Challenge />) })
  return result!
}

afterEach(cleanup)
beforeEach(() => { fixture.method = 'passkey'; fixture.preferred = 'passkey'; fixture.status = 'identifier_verified'; fixture.reauthentication = false; fixture.credentials = ['password', 'otp', 'passkey', 'recovery_code']; fixture.expired = undefined; fixture.error = undefined })

it('opens the preferred passkey path without a password field or premature OTP links', async () => {
  const { container } = await renderChallenge()
  expect(screen.getByRole('button', { name: 'Passkey verification' }).getAttribute('data-primary')).toBe('true')
  expect(container.querySelector('input[name="credential"]')).toBeNull()
  expect(screen.queryByRole('link', { name: 'Use an authenticator app' })).toBeNull()
  const password = screen.getByRole('link', { name: 'Use password' })
  expect(password.getAttribute('href')).toBe('/login/password?login_id=login&ui_locales=en-US')
  expect(password.closest('details')?.open).toBe(false)
})

it('uses the password path despite the saved passkey preference and links to the passkey path', async () => {
  fixture.method = 'password'
  const { container } = await renderChallenge()
  expect(container.querySelector('input[name="credential"][type="password"]')).not.toBeNull()
  expect(screen.queryByRole('button', { name: 'Passkey verification' })).toBeNull()
  const passkey = screen.getByRole('link', { name: 'Sign in with a passkey' })
  expect(passkey.getAttribute('href')).toBe('/login/passkey?login_id=login&ui_locales=en-US')
  expect(passkey.closest('details')?.open).toBe(false)
  expect(container.querySelector('form')?.getAttribute('action')).toBe('/login/password')
})

it('does not offer password re-entry after the password factor is complete', async () => {
  fixture.status = 'mfa_required'
  await renderChallenge()
  expect(screen.getByRole('button', { name: 'Passkey verification' })).toBeTruthy()
  expect(screen.queryByRole('link', { name: 'Use password' })).toBeNull()
})

it.each([
  ['otp', 'Enter verification code', '/login/recovery-code?login_id=login&ui_locales=en-US'],
  ['recovery-code', 'Enter recovery code', '/login/otp?login_id=login&ui_locales=en-US'],
])('renders the %s route and uses method paths for alternatives', async (method, title, alternative) => {
  fixture.method = method
  fixture.status = 'mfa_required'
  const { container } = await renderChallenge()
  expect(screen.getByRole('heading', { name: title })).toBeTruthy()
  expect(container.querySelector('form')?.getAttribute('action')).toBe(`/login/${method}`)
  const alternatives = container.querySelector('details')!
  expect(alternatives.open).toBe(false)
  expect(alternatives.querySelector(`a[href="${alternative}"]`)).not.toBeNull()
  expect(alternatives.contains(screen.getByRole('link', { name: 'Sign in with a passkey' }))).toBe(true)
  expect(screen.queryByRole('link', { name: 'Use password' })).toBeNull()
})

it('offers configured second factors in the MFA stage', async () => {
  fixture.status = 'mfa_required'
  fixture.reauthentication = true
  fixture.credentials = ['passkey', 'otp']
  const { container } = await renderChallenge()
  const alternatives = container.querySelector('details')!
  expect(alternatives.contains(screen.getByRole('link', { name: 'Use an authenticator app' }))).toBe(true)
  expect(screen.queryByRole('link', { name: 'Use password' })).toBeNull()
  expect(screen.queryByRole('link', { name: 'Use a recovery code' })).toBeNull()
})

it('omits other methods when no alternative credential is configured', async () => {
  fixture.credentials = ['passkey']
  await renderChallenge()
  expect(screen.queryByText('Other verification methods')).toBeNull()
})

it('replaces the form with a restart once the login has expired', async () => {
  fixture.status = 'expired'
  fixture.expired = { restartAvailable: true }
  const { container } = await renderChallenge()
  expect(screen.queryByText('Other verification methods')).toBeNull()
  expect(screen.getByRole('heading', { name: 'Sign-in expired' })).toBeTruthy()
  expect(screen.queryByRole('alert')).toBeNull()
  expect(screen.getByRole('button', { name: 'Restart sign-in' })).toBeTruthy()
  expect(container.querySelector<HTMLInputElement>('input[name="intent"]')?.value).toBe('restart')
})

it('leads back to the application when the authorization request is gone too', async () => {
  fixture.status = 'expired'
  fixture.expired = { restartAvailable: false, signInAgainUri: 'https://rp.example.com/login' }
  await renderChallenge()
  expect(screen.queryByRole('button', { name: 'Restart sign-in' })).toBeNull()
  expect(screen.getByRole('link', { name: 'Sign in again' }).getAttribute('href')).toBe('https://rp.example.com/login')
})

it('never links to an address that is not a web page', async () => {
  fixture.status = 'expired'
  fixture.expired = { restartAvailable: false, signInAgainUri: 'javascript:alert(1)' }
  await renderChallenge()
  expect(screen.queryByRole('link')).toBeNull()
})
