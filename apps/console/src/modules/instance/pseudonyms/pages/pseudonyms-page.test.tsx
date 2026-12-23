import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { PseudonymsPage } from './pseudonyms-page'
import { renderWithLocale } from '#/test/render'

const mocks = vi.hoisted(() => ({
  allowed: true,
  generate: vi.fn(),
  browse: false,
  query: vi.fn(),
}))

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
}))

vi.mock('#/components/workspace-gate', () => ({
  ConsoleWorkspaceGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

vi.mock('#/lib/workspace', () => ({
  useWorkspace: () => ({ data: { effectivePermissions: {} } }),
}))

vi.mock('#/lib/graphql/affordances', () => ({
  fieldAffordance: () => mocks.browse,
}))

vi.mock('#/lib/graphql/use-console-query', () => ({
  sameVariable: () => () => false,
  useConsoleQuery: (_document: unknown, variables: object | null) => mocks.query(variables),
}))

vi.mock('../lib/pseudonym-scope', () => ({
  canGeneratePseudonyms: () => mocks.allowed,
}))

vi.mock('../hooks/pseudonym-mutations', () => ({
  usePseudonymMutations: () => ({ generate: mocks.generate }),
}))

async function generateFromId(value: string) {
  await userEvent.type(screen.getByRole('textbox', { name: 'User or session ID' }), value)
  await userEvent.click(screen.getByRole('button', { name: 'Generate pseudonyms' }))
}

describe('pseudonym generation', () => {
  beforeEach(() => {
    mocks.allowed = true
    mocks.generate.mockReset()
    mocks.browse = false
    mocks.query.mockReset()
  })

  it('can select a user and then one of their sessions', async () => {
    mocks.browse = true
    mocks.query.mockImplementation((variables: { userId?: string } | null) => ({
      status: variables ? 'ready' : 'idle',
      data: variables?.userId
        ? {
            user: {
              sessions: {
                edges: [{
                  node: {
                    id: 'session-1',
                    deviceName: 'Work laptop',
                    createdAt: '2026-11-01T00:00:00Z',
                  },
                }],
              },
            },
          }
        : { users: { edges: [{ node: { id: 'user-1', username: 'Ada' } }] } },
    }))
    mocks.generate.mockResolvedValue({
      data: { generatePseudonyms: { kind: 'SESSION', pseudonyms: [] } },
      errors: [],
    })
    renderWithLocale(<PseudonymsPage />)
    const user = userEvent.setup()
    await user.click(screen.getByRole('combobox', { name: 'Object type' }))
    await user.click(await screen.findByRole('option', { name: 'Session' }))
    await user.click(screen.getByRole('combobox', { name: 'User' }))
    await user.click(await screen.findByRole('option', { name: 'Ada' }))
    expect(screen.getByRole('button', { name: 'Generate pseudonyms' })).toHaveProperty('disabled', true)
    await user.click(screen.getByRole('combobox', { name: 'Session' }))
    await user.click(await screen.findByRole('option', { name: /Work laptop/ }))
    await user.click(screen.getByRole('button', { name: 'Generate pseudonyms' }))

    expect(mocks.query).toHaveBeenCalledWith({ userId: 'user-1', first: 20 })
    expect(mocks.generate).toHaveBeenCalledWith('session-1')
  })

  it('lists one pseudonym per key and drops them once the input changes', async () => {
    const entry = { keyCreatedAt: '2026-11-01T00:00:00Z' }
    mocks.generate.mockResolvedValue({
      data: {
        generatePseudonyms: {
          kind: 'USER',
          pseudonyms: [
            { ...entry, value: 'hmac:new', keyId: 'new', keyStatus: 'ACTIVE', current: true },
            { ...entry, value: 'hmac:old', keyId: 'old', keyStatus: 'RETIRED', current: false },
          ],
        },
      },
      errors: [],
    })
    renderWithLocale(<PseudonymsPage />)
    await generateFromId('user-1')

    expect(await screen.findByText('hmac:new')).toBeTruthy()
    expect(screen.getByText('hmac:old')).toBeTruthy()
    expect(screen.getByText('Currently used')).toBeTruthy()
    // A result never stands beside an input it does not belong to.
    await userEvent.type(screen.getByRole('textbox'), 'x')
    expect(screen.queryByText('hmac:new')).toBeNull()
  })

  it('shows a rejected value at the field', async () => {
    mocks.generate.mockResolvedValue({
      data: null,
      errors: [
        {
          message: 'Enter the ID of a user or session.',
          fields: [{ path: 'id', field: 'id', message: 'Enter the ID of a user or session.' }],
        },
      ],
    })
    renderWithLocale(<PseudonymsPage />)
    await generateFromId('nonsense')
    expect(await screen.findByText('Enter the ID of a user or session.')).toBeTruthy()
    await waitFor(() =>
      expect(screen.getByRole('textbox').getAttribute('aria-invalid')).toBe('true'),
    )
  })

  it('offers no generation without the permission', () => {
    mocks.allowed = false
    renderWithLocale(<PseudonymsPage />)
    expect(screen.getByText('Pseudonyms are not available')).toBeTruthy()
    expect(screen.queryByRole('textbox')).toBeNull()
  })
})
