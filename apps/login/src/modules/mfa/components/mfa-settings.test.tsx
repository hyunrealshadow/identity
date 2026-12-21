// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import type { ComponentType } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

const fixture = vi.hoisted(() => ({
  search: {} as { resume?: string },
  passkeys: [] as Array<{ id: string; name: string }>,
  remaining: 0,
  enrollment: undefined as { secret: string; otp_auth_uri: string; enrollment_token: string; recovery_codes: Array<string> } | undefined,
  ensure: vi.fn(),
}))
vi.mock('@tanstack/react-router', async (original) => ({
  ...await original<typeof import('@tanstack/react-router')>(),
  createFileRoute: () => (options: unknown) => ({ options }),
}))
vi.mock('#/modules/account/components/account-context', () => ({ useAccount: () => ({
  locale: 'en-US', flash: {}, mfa: { enrollment: fixture.enrollment },
  data: { account: { username: 'person' }, passkeys: fixture.passkeys,
    security: { totpEnabled: false, preferredMfaMethod: 'passkey', recoveryCodesRemaining: fixture.remaining } },
}) }))
vi.mock('#/modules/passkey/components/passkey-settings', () => ({ PasskeySettings: () => null }))
vi.mock('#/modules/mfa/components/mfa-priority', () => ({ MfaPriority: () => null }))
vi.mock('#/modules/account/components/account-action-form', () => ({ AccountActionForm: ({ children }: { children: React.ReactNode }) => <form>{children}</form> }))
vi.mock('#/modules/mfa/components/totp-qr-code', () => ({ TotpQrCode: () => <div data-testid="totp-qr" /> }))

import { AccountStepUpProvider, type AccountStepUpAdapter } from '#/modules/account/components/account-step-up'
import { accountResumeKey } from '#/modules/account/lib/account-reauth'
import { Route } from '#/routes/account/security'
const Security = Route.options.component as ComponentType & { preload?: () => Promise<unknown> }
const adapter: AccountStepUpAdapter = {
  ensure: (action) => fixture.ensure(action),
  useRequired: () => false,
  resumeKey: accountResumeKey,
  useResume: (key) => ({
    requested: key !== undefined && fixture.search.resume === key,
    acknowledge: () => { fixture.search = {} },
  }),
  failureMessage: () => 'Request failed',
}
async function renderSecurity() {
  await Security.preload?.()
  await act(async () => {
    render(<AccountStepUpProvider adapter={adapter}><Security /></AccountStepUpProvider>)
  })
}
async function openSetup() {
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Set up authenticator app' })))
  return screen.findByRole('dialog')
}

beforeEach(() => {
  fixture.search = {}
  fixture.passkeys = []
  fixture.remaining = 0
  fixture.ensure.mockReset().mockResolvedValue({ status: 'ready' })
  fixture.enrollment = { secret: 'secret', otp_auth_uri: 'otpauth://totp/demo', enrollment_token: 'protected', recovery_codes: [] }
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

it('skips recovery-code saving when TOTP reuses the account recovery codes', async () => {
  await renderSecurity()
  const dialog = await openSetup()
  expect(within(dialog).getByRole('button', { name: 'Scan QR code' })).toBeTruthy()
  expect(within(dialog).getByRole('heading', { name: 'Configure your authenticator' })).toBeTruthy()
  expect(within(dialog).getAllByRole('listitem')).toHaveLength(2)
  expect(within(dialog).queryByText('Save these recovery codes before adding a verification method')).toBeNull()
})

it('requires saving newly generated codes before configuring the authenticator', async () => {
  fixture.enrollment!.recovery_codes = ['ABCD-EFGH']
  await renderSecurity()
  const dialog = await openSetup()
  expect(within(dialog).getByRole('heading', { name: 'Save your recovery codes' })).toBeTruthy()
  expect(within(dialog).queryByRole('button', { name: 'Scan QR code' })).toBeNull()
  expect(within(dialog).getAllByRole('listitem')).toHaveLength(3)
})

it('shows shared recovery-code management for passkey-only accounts', async () => {
  fixture.enrollment = undefined
  fixture.passkeys = [{ id: 'key', name: 'Laptop' }]
  fixture.remaining = 10
  await renderSecurity()
  expect(screen.getByText('Recovery codes')).toBeTruthy()
  expect(screen.getByText('10 recovery codes remaining')).toBeTruthy()
})

it('starts a new enrollment only after authentication allows it', async () => {
  fixture.enrollment = undefined
  fixture.ensure.mockResolvedValue({ status: 'pending' })
  await renderSecurity()
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Set up authenticator app' })))
  expect(fixture.ensure).toHaveBeenCalledWith('begin-totp')
  expect(screen.queryByRole('dialog')).toBeNull()
})

it('returns to code verification after reauthentication interrupted it', async () => {
  fixture.search = { resume: 'mfa-setup' }
  await renderSecurity()
  const dialog = await screen.findByRole('dialog')
  expect(fixture.ensure).toHaveBeenCalledWith('prepare-confirm-totp')
  expect(within(dialog).getByRole('heading', { name: 'Enter the verification code' })).toBeTruthy()
  expect(fixture.search).toEqual({})
})
