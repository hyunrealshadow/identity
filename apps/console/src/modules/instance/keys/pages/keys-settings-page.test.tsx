import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { ConsoleKeysQuery } from '#/generated/graphql'
import { clearAuthSession, setAuthSession } from '#/lib/auth/session'
import { ReauthenticationControlContext } from '#/lib/auth/reauthentication-control'
import { ConsoleStepUpProvider } from '#/lib/graphql/step-up'
import { KeysSettingsPage } from '#/modules/instance/keys/pages/keys-settings-page'
import { renderWithLocale } from '#/test/render'

const mocks = vi.hoisted(() => ({
  navigate: vi.fn(),
  signIn: vi.fn(),
  /** `kid` of the access token Console holds. */
  sessionKid: 'kid-signing-1',
  rotate: vi.fn(),
  rotateAndRevoke: vi.fn(),
  revoke: vi.fn(),
  createSigning: vi.fn(),
  createRequestEncryption: vi.fn(),
  setDefaultSigningAlgorithm: vi.fn(),
  refresh: vi.fn(),
  flashSuccess: vi.fn(),
}))

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => mocks.navigate,
}))

vi.mock('#/lib/auth/context', () => ({
  useAuth: () => ({
    signIn: mocks.signIn,
    accessToken: () =>
      [btoa(JSON.stringify({ alg: 'ES256', kid: mocks.sessionKid })), 'payload', 'signature']
        .map((part) => part.replace(/=+$/, ''))
        .join('.'),
    requireReauthentication: vi.fn(),
    reauthenticationPopup: null,
  }),
}))

vi.mock('#/lib/flash', () => ({
  flash: {
    success: mocks.flashSuccess,
    error: vi.fn(),
    info: vi.fn(),
  },
}))

vi.mock('../../settings/components/instance-settings-context', () => ({
  useInstanceSettings: () => ({
    permissionsPending: false,
    keys: {
      read: true,
      create: true,
      createRequestEncryption: true,
      rotate: true,
      rotateAndRevoke: true,
      revoke: true,
    },
  }),
}))

vi.mock('#/lib/graphql/use-console-query', () => ({
  useConsoleQuery: (_document: unknown, variables: Record<string, unknown> | null) => {
    if (variables && 'filter' in variables) {
      const data: ConsoleKeysQuery = {
        keys: {
          totalCount: 1,
          pageInfo: {
            hasNextPage: false,
            hasPreviousPage: false,
            startCursor: null,
            endCursor: null,
          },
          edges: [
            {
              cursor: 'cursor-1',
              node: {
                id: 'key-1',
                keyId: 'kid-signing-1',
                keyIds: ['kid-signing-1'],
                use: 'SIGNING',
                status: 'ACTIVE',
                inUse: true,
                algorithms: ['ES256'],
                createdAt: '2026-11-01T00:00:00Z',
                expiresAt: '2027-11-01T00:00:00Z',
              } as ConsoleKeysQuery['keys']['edges'][number]['node'],
            },
          ],
        },
      }
      return {
        status: 'ready',
        data,
        errors: [],
        partial: false,
        forbidden: false,
        unauthorized: false,
        refreshing: false,
        refresh: mocks.refresh,
        refetchResult: vi.fn(),
      }
    }
    if (variables && !('filter' in variables)) {
      return {
        status: 'ready',
        data: {
          instanceMetadata: { jwksUri: 'https://identity.example.test/.well-known/keys' },
          defaultSigningAlgorithm: 'ML_DSA_65',
          activeSigningAlgorithms: ['ML_DSA_65', 'ES256'],
          requestEncryptionKeyAlgorithms: [
            {
              keyAlgorithm: 'ML_KEM_768_X25519',
              keyName: 'MLKEM768-X25519',
              algorithms: ['HPKE-9', 'HPKE-9-KE'],
            },
            { keyAlgorithm: 'ECDSA_P256', keyName: 'EC P-256', algorithms: ['ECDH-ES'] },
          ],
          signingKeyAlgorithms: [
            { algorithm: 'ML_DSA_44', keyAlgorithm: 'ML_DSA_44', keyName: 'ML-DSA-44' },
            { algorithm: 'ML_DSA_65', keyAlgorithm: 'ML_DSA_65', keyName: 'ML-DSA-65' },
            { algorithm: 'ES256', keyAlgorithm: 'ECDSA_P256', keyName: 'ECDSA P-256' },
          ],
        },
        errors: [],
        partial: false,
        forbidden: false,
        unauthorized: false,
        refreshing: false,
        refresh: vi.fn(),
        refetchResult: vi.fn(),
      }
    }
    return {
      status: 'ready',
      data: { instanceMetadata: { jwksUri: 'https://identity.example.test/.well-known/keys' } },
      errors: [],
      partial: false,
      forbidden: false,
      unauthorized: false,
      refreshing: false,
      refresh: vi.fn(),
      refetchResult: vi.fn(),
    }
  },
}))

vi.mock('../hooks/key-mutations', () => ({
  useKeyMutations: () => ({
    createSigning: mocks.createSigning,
    createRequestEncryption: mocks.createRequestEncryption,
    setDefaultSigningAlgorithm: mocks.setDefaultSigningAlgorithm,
    rotate: mocks.rotate,
    rotateAndRevoke: mocks.rotateAndRevoke,
    revoke: mocks.revoke,
  }),
}))

async function openRotateConfirmation() {
  const actionsButton = await screen.findByRole('button', { name: 'Actions for kid-signing-1' })
  await userEvent.click(actionsButton)
  const menu = await screen.findByRole('menu')
  await userEvent.click(within(menu).getByRole('menuitem', { name: 'Rotate key' }))
  return await screen.findByRole('dialog')
}

beforeEach(() => {
  mocks.navigate.mockReset()
  mocks.signIn.mockReset()
  mocks.sessionKid = 'kid-signing-1'
  mocks.rotate.mockReset()
  mocks.rotateAndRevoke.mockReset()
  mocks.revoke.mockReset()
  mocks.createSigning.mockReset()
  mocks.createRequestEncryption.mockReset()
  mocks.setDefaultSigningAlgorithm.mockReset()
  mocks.refresh.mockReset()
  mocks.flashSuccess.mockReset()
})

describe('keys confirmation dialog', () => {
  it('stays open and renders feedback when key rotation returns an error payload', async () => {
    mocks.rotate.mockResolvedValueOnce({
      data: null,
      errors: [{ message: 'Key rotation failed', fields: [] }],
      failure: {
        kind: 'graphql',
        code: 'key_rotation_failed',
        requestId: 'req-key-rotate-1',
        traceId: 'trace-key-rotate-1',
      },
      forbidden: false,
      requestId: 'req-key-rotate-1',
      traceId: 'trace-key-rotate-1',
    })

    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    const dialog = await openRotateConfirmation()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Rotate key' }))

    await waitFor(() => {
      expect(within(screen.getByRole('dialog')).queryByRole('alert')).not.toBeNull()
    })
    expect(screen.queryByRole('dialog')).not.toBeNull()
    expect(mocks.flashSuccess).not.toHaveBeenCalled()
    expect(mocks.signIn).not.toHaveBeenCalled()
  })

  it('stays open on network failure and closes after a successful retry', async () => {
    mocks.rotate
      .mockRejectedValueOnce(new Error('network down'))
      .mockResolvedValueOnce({
        data: { rotateKey: { id: 'key-1' } },
        errors: [],
        forbidden: false,
      })

    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    const dialog = await openRotateConfirmation()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Rotate key' }))

    await waitFor(() => {
      expect(within(screen.getByRole('dialog')).queryByRole('alert')).not.toBeNull()
    })
    expect(mocks.flashSuccess).not.toHaveBeenCalled()

    await userEvent.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Rotate key' }),
    )

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).toBeNull()
    })
    expect(mocks.flashSuccess).toHaveBeenCalledTimes(1)
    // The previous key still verifies the session's token.
    expect(mocks.signIn).not.toHaveBeenCalled()
    expect(mocks.refresh).toHaveBeenCalled()
  })
})

describe('revoking the key behind the session', () => {
  async function rotateAndRevoke() {
    mocks.rotateAndRevoke.mockResolvedValueOnce({
      data: { rotateAndRevokeKey: { id: 'key-1' } },
      errors: [],
      forbidden: false,
    })
    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for kid-signing-1' }))
    const menu = await screen.findByRole('menu')
    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Rotate and revoke' }))
    return await screen.findByRole('dialog')
  }

  it('warns and signs in again when the key signed the session', async () => {
    const dialog = await rotateAndRevoke()
    expect(within(dialog).queryByText(/Console signs you in again/)).not.toBeNull()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Rotate and revoke' }))

    await waitFor(() => {
      expect(mocks.signIn).toHaveBeenCalledTimes(1)
    })
  })

  it('stays signed in when another key signed the session', async () => {
    mocks.sessionKid = 'kid-signing-2'
    const dialog = await rotateAndRevoke()
    expect(within(dialog).queryByText(/Console signs you in again/)).toBeNull()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Rotate and revoke' }))

    await waitFor(() => {
      expect(mocks.refresh).toHaveBeenCalled()
    })
    expect(mocks.signIn).not.toHaveBeenCalled()
  })
})

describe('default signing algorithm and setAsDefault', () => {
  it('makes a key the default from its row only once confirmed', async () => {
    mocks.setDefaultSigningAlgorithm.mockResolvedValueOnce({
      data: { setDefaultSigningAlgorithm: { defaultSigningAlgorithm: 'ES256' } },
      errors: [],
      forbidden: false,
    })

    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for kid-signing-1' }))
    const menu = await screen.findByRole('menu')
    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Set as default' }))
    const dialog = await screen.findByRole('dialog')
    expect(mocks.setDefaultSigningAlgorithm).not.toHaveBeenCalled()

    await userEvent.click(within(dialog).getByRole('button', { name: 'Set as default' }))
    await waitFor(() => {
      expect(mocks.setDefaultSigningAlgorithm).toHaveBeenCalledWith('ES256')
    })
    expect(mocks.flashSuccess).toHaveBeenCalledTimes(1)
    // Nothing the console holds was withdrawn, so it stays signed in.
    expect(mocks.signIn).not.toHaveBeenCalled()
  })

  it.each([
    { use: 'SIGNING', button: 'Add signing key' },
    { use: 'REQUEST_ENCRYPTION', button: 'Add request encryption key' },
  ] as const)('checks $use authentication before opening the key form', async ({ use, button }) => {
    const now = Math.floor(Date.now() / 1_000)
    const session = {
      accessToken: 'access-token',
      idToken: 'id-token',
      expiresAt: Date.now() + 60_000,
      scope: 'management.key.read management.key.write',
      grantedScopes: ['management.key.read', 'management.key.write'],
      claims: {
        sub: 'subject',
        iss: 'https://identity.example.test',
        aud: 'console',
        exp: now + 60,
        acr: 'aal2',
        auth_time: now - 301,
      },
    }
    const reauthenticate = vi.fn().mockResolvedValue(undefined)
    let finishPopup!: () => void
    const waitForReauthentication = () => new Promise<void>((resolve) => { finishPopup = resolve })
    setAuthSession(session)
    try {
      renderWithLocale(
        <ReauthenticationControlContext.Provider
          value={{ requireReauthentication: reauthenticate, waitForReauthentication }}
        >
          <ConsoleStepUpProvider>
            <KeysSettingsPage use={use} search={{}} />
          </ConsoleStepUpProvider>
        </ReauthenticationControlContext.Provider>,
      )

      const trigger = screen.getByRole('button', { name: new RegExp('^' + button) })
      await userEvent.click(trigger)
      expect(reauthenticate).toHaveBeenCalledOnce()
      expect(screen.queryByRole('dialog')).toBeNull()
      // While the popup is open the button is busy.
      expect((trigger as HTMLButtonElement).disabled).toBe(true)
      expect(trigger.getAttribute('aria-busy')).toBe('true')
      expect(mocks.createSigning).not.toHaveBeenCalled()
      expect(mocks.createRequestEncryption).not.toHaveBeenCalled()

      // The popup replaces the session; the dialog opens without another click.
      await act(async () => {
        setAuthSession({ ...session, claims: { ...session.claims, auth_time: now } })
        finishPopup()
      })
      expect(await screen.findByRole('dialog')).toBeTruthy()
      expect(reauthenticate).toHaveBeenCalledOnce()
      expect(mocks.createSigning).not.toHaveBeenCalled()
      expect(mocks.createRequestEncryption).not.toHaveBeenCalled()
    } finally {
      clearAuthSession()
    }
  })

  it('passes setAsDefault when adding a signing key', async () => {
    mocks.createSigning.mockResolvedValueOnce({
      data: { createSigningKey: { key: { id: 'key-2' } } },
      errors: [],
      forbidden: false,
    })

    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Add signing key' }))
    const dialog = await screen.findByRole('dialog')
    const add = within(dialog).getByRole('button', { name: 'Add key' })
    // Nothing is chosen for the administrator.
    expect(within(dialog).getByText('Choose a signing algorithm')).toBeTruthy()
    expect((add as HTMLButtonElement).disabled).toBe(true)
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Signing algorithm' }))
    await userEvent.click(await screen.findByRole('option', { name: /^ML-DSA-65/ }))
    const checkbox = within(dialog).getByRole('checkbox', {
      name: 'Set as default signing algorithm',
    })
    await userEvent.click(checkbox)
    await userEvent.click(add)

    await waitFor(() => {
      expect(mocks.createSigning).toHaveBeenCalledWith('ML_DSA_65', 'ML_DSA_65', true)
    })
    expect(mocks.flashSuccess).toHaveBeenCalledTimes(1)
  })
})

describe('request encryption keys', () => {
  it('adds a key for the one algorithm the administrator chooses', async () => {
    mocks.createRequestEncryption.mockResolvedValueOnce({
      data: { createRequestEncryptionKey: { key: { id: 'key-2' } } },
      errors: [],
      forbidden: false,
    })

    renderWithLocale(<KeysSettingsPage use="REQUEST_ENCRYPTION" search={{}} />)
    await userEvent.click(
      await screen.findByRole('button', { name: 'Add request encryption key' }),
    )
    const dialog = await screen.findByRole('dialog')
    const add = within(dialog).getByRole('button', { name: 'Add key' })
    expect(within(dialog).getByText('Choose a key type')).toBeTruthy()
    expect((add as HTMLButtonElement).disabled).toBe(true)
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Key type' }))
    await userEvent.click(await screen.findByRole('option', { name: /^MLKEM768-X25519/ }))
    // The key type alone is not enough: the algorithm is chosen too.
    expect((add as HTMLButtonElement).disabled).toBe(true)
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Encryption algorithm' }))
    expect(await screen.findByRole('option', { name: /^HPKE-9\s*Integrated encryption/ })).toBeTruthy()
    await userEvent.click(await screen.findByRole('option', { name: /^HPKE-9-KE/ }))
    // Another key type clears the algorithm chosen for the previous one.
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Key type' }))
    await userEvent.click(await screen.findByRole('option', { name: /^EC P-256/ }))
    expect((add as HTMLButtonElement).disabled).toBe(true)
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Encryption algorithm' }))
    await userEvent.click(await screen.findByRole('option', { name: /^ECDH-ES/ }))
    await userEvent.click(add)

    await waitFor(() => {
      expect(mocks.createRequestEncryption).toHaveBeenCalledWith('ECDH-ES', 'ECDSA_P256')
    })
    expect(mocks.flashSuccess).toHaveBeenCalledTimes(1)
    expect(mocks.createSigning).not.toHaveBeenCalled()
  })

  it('lets the only key be revoked and keeps the console signed in', async () => {
    mocks.revoke.mockResolvedValueOnce({
      data: { revokeKey: { key: { id: 'key-1' } } },
      errors: [],
      forbidden: false,
    })

    renderWithLocale(<KeysSettingsPage use="REQUEST_ENCRYPTION" search={{}} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for kid-signing-1' }))
    const menu = await screen.findByRole('menu')
    expect(within(menu).queryByRole('menuitem', { name: 'Set as default' })).toBeNull()
    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Revoke' }))
    const dialog = await screen.findByRole('dialog')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Revoke' }))

    await waitFor(() => {
      expect(mocks.revoke).toHaveBeenCalledWith('key-1')
    })
    expect(mocks.signIn).not.toHaveBeenCalled()
  })

  it('does not offer to revoke the only signing key', async () => {
    renderWithLocale(<KeysSettingsPage use="SIGNING" search={{}} />)
    await userEvent.click(await screen.findByRole('button', { name: 'Actions for kid-signing-1' }))
    const menu = await screen.findByRole('menu')
    expect(within(menu).queryByRole('menuitem', { name: 'Revoke' })).toBeNull()
  })
})
