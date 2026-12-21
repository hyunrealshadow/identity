import { act, renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ConsoleCreateSigningKeyDocument } from '#/generated/graphql'
import { ReauthenticationControlContext } from '#/lib/auth/reauthentication-control'
import { clearAuthSession, setAuthSession, type AuthSession } from '#/lib/auth/session'
import { RequestableAccessContext } from './access-context'
import { ConsoleStepUpProvider, useConsoleStepUpGate } from './step-up'

const mocks = vi.hoisted(() => ({
  forbidden: vi.fn(),
}))

vi.mock('#/lib/i18n', () => ({
  useTranslator: () => (key: string) => key,
}))

vi.mock('#/lib/toast', () => ({ toast: { error: mocks.forbidden } }))

function session(authAge: number, grantedScopes: string[] = ['management.key.read', 'management.key.write']): AuthSession {
  const now = Math.floor(Date.now() / 1_000)
  return {
    accessToken: 'access-token',
    idToken: 'id-token',
    expiresAt: Date.now() + 60_000,
    scope: grantedScopes.join(' '),
    grantedScopes,
    claims: {
      sub: 'subject',
      iss: 'https://issuer.example.test',
      aud: 'console',
      exp: now + 60,
      acr: 'aal2',
      auth_time: now - authAge,
    },
  }
}

function renderKeyAction(
  current: AuthSession,
  requestable: { session: AuthSession; scopes: string[] } | null = null,
) {
  setAuthSession(current)
  let finishPopup!: () => void
  const reauthenticate = vi.fn().mockResolvedValue(undefined)
  const waitForReauthentication = vi.fn(() => new Promise<void>((resolve) => { finishPopup = resolve }))
  const open = vi.fn()
  const { result } = renderHook(
    () => useConsoleStepUpGate({ operation: ConsoleCreateSigningKeyDocument, onReady: open }),
    {
      wrapper: ({ children }: { children: ReactNode }) => (
        <ReauthenticationControlContext.Provider
          value={{ requireReauthentication: reauthenticate, waitForReauthentication }}
        >
          <RequestableAccessContext.Provider value={requestable}>
            <ConsoleStepUpProvider>{children}</ConsoleStepUpProvider>
          </RequestableAccessContext.Provider>
        </ReauthenticationControlContext.Provider>
      ),
    },
  )
  return {
    open,
    reauthenticate,
    result,
    click: () => act(async () => { void result.current.run() }),
    finishPopup: (next?: AuthSession) =>
      act(async () => {
        if (next) setAuthSession(next)
        finishPopup()
      }),
  }
}

afterEach(() => clearAuthSession())

describe('Console dialog step-up', () => {
  it('opens directly with a fresh token that already covers the operation', async () => {
    const action = renderKeyAction(session(0))
    expect(action.result.current.required).toBe(false)
    await action.click()
    expect(action.open).toHaveBeenCalledOnce()
    expect(action.reauthenticate).not.toHaveBeenCalled()
  })

  it('opens the dialog once the popup replaces a stale session', async () => {
    const action = renderKeyAction(session(301))
    expect(action.result.current.required).toBe(true)
    await action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.result.current.pending).toBe(true)
    expect(action.reauthenticate).toHaveBeenCalledWith(
      expect.objectContaining({
        acrValues: 'aal2',
        maxAge: 300,
        requiredScopes: ['management.key.read', 'management.key.write'],
      }),
      expect.objectContaining({ reason: 'step_up', manual: true }),
    )

    await action.finishPopup(session(0))
    expect(action.open).toHaveBeenCalledOnce()
    expect(action.result.current.pending).toBe(false)
  })

  it('keeps the dialog closed when the popup ends without a new session', async () => {
    const action = renderKeyAction(session(301))
    await action.click()
    await action.finishPopup()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.result.current.pending).toBe(false)
  })

  it('uses the current session snapshot for scopes clipped from a stale token', async () => {
    const current = session(301, ['management.key.read'])
    const action = renderKeyAction(current, {
      session: current,
      scopes: ['management.key.write'],
    })
    await action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.reauthenticate).toHaveBeenCalledOnce()
  })

  it('blocks a denied operation without asking for reauthentication', async () => {
    const action = renderKeyAction(session(301, []), {
      session: session(301, []),
      scopes: ['management.key.write'],
    })
    await action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.reauthenticate).not.toHaveBeenCalled()
    expect(mocks.forbidden).toHaveBeenCalledOnce()
  })
})
