import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ConsoleCreateSigningKeyDocument } from '#/generated/graphql'
import { clearAuthSession, setAuthSession, type AuthSession } from '#/lib/auth/session'
import { RequestableAccessContext } from './access-context'
import { DialogReauthenticationContext } from './dialog-reauthentication-context'
import { useDialogPreflight } from './use-dialog-preflight'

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
  const reauthenticate = vi.fn().mockResolvedValue(undefined)
  const open = vi.fn()
  const { result } = renderHook(useDialogPreflight, {
    wrapper: ({ children }: { children: ReactNode }) => (
      <DialogReauthenticationContext.Provider value={reauthenticate}>
        <RequestableAccessContext.Provider value={requestable}>
          {children}
        </RequestableAccessContext.Provider>
      </DialogReauthenticationContext.Provider>
    ),
  })
  return {
    open,
    reauthenticate,
    click: () => result.current(ConsoleCreateSigningKeyDocument, open),
  }
}

afterEach(() => clearAuthSession())

describe('Console modal admission', () => {
  it('opens directly with a fresh token that already covers the operation', () => {
    const action = renderKeyAction(session(0))
    action.click()
    expect(action.open).toHaveBeenCalledOnce()
    expect(action.reauthenticate).not.toHaveBeenCalled()
  })

  it('keeps the modal closed until the user chooses the action with a fresh token', () => {
    const action = renderKeyAction(session(301))
    action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.reauthenticate).toHaveBeenCalledWith(
      expect.objectContaining({
        acrValues: 'aal2',
        maxAge: 300,
        requiredScopes: ['management.key.read', 'management.key.write'],
      }),
      expect.objectContaining({ reason: 'step_up' }),
    )

    setAuthSession(session(0))
    expect(action.open).not.toHaveBeenCalled()
    action.click()
    expect(action.open).toHaveBeenCalledOnce()
    expect(action.reauthenticate).toHaveBeenCalledOnce()
  })

  it('uses the current session snapshot for scopes clipped from a stale token', () => {
    const current = session(301, ['management.key.read'])
    const action = renderKeyAction(current, {
      session: current,
      scopes: ['management.key.write'],
    })
    action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.reauthenticate).toHaveBeenCalledOnce()
  })

  it('blocks a denied operation without asking for reauthentication', () => {
    const action = renderKeyAction(session(301, []), {
      session: session(301, []),
      scopes: ['management.key.write'],
    })
    action.click()
    expect(action.open).not.toHaveBeenCalled()
    expect(action.reauthenticate).not.toHaveBeenCalled()
    expect(mocks.forbidden).toHaveBeenCalledOnce()
  })
})
