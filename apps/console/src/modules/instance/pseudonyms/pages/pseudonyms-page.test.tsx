import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { PseudonymsPage } from './pseudonyms-page'
import { renderWithLocale } from '#/test/render'

const mocks = vi.hoisted(() => ({
  allowed: true,
  generate: vi.fn(),
  resolve: vi.fn(),
}))

vi.mock('@tanstack/react-router', () => ({
  useNavigate: () => vi.fn(),
}))

vi.mock('#/components/text-link', () => ({
  TextLink: ({ params, children }: { params: { userId: string }; children: ReactNode }) => (
    <a href={`/users/${params.userId}`}>{children}</a>
  ),
}))

vi.mock('#/components/workspace-gate', () => ({
  ConsoleWorkspaceGate: ({ children }: { children: ReactNode }) => <>{children}</>,
}))

vi.mock('#/lib/workspace', () => ({
  useWorkspace: () => ({ data: { effectivePermissions: {} } }),
}))

vi.mock('../lib/pseudonym-scope', () => ({
  canConvertPseudonyms: () => mocks.allowed,
}))

vi.mock('../hooks/pseudonym-mutations', () => ({
  usePseudonymMutations: () => ({ generate: mocks.generate, resolve: mocks.resolve }),
}))

async function convert(value: string) {
  await userEvent.type(screen.getByRole('textbox', { name: 'ID or pseudonym' }), value)
  await userEvent.click(screen.getByRole('button', { name: 'Convert' }))
}

describe('pseudonym conversion', () => {
  beforeEach(() => {
    mocks.allowed = true
    mocks.generate.mockReset()
    mocks.resolve.mockReset()
  })

  it('finds the user behind a pseudonym', async () => {
    mocks.resolve.mockResolvedValue({
      data: { resolvePseudonym: { kind: 'USER', keyId: 'key-1', subjectId: 'user-1' } },
      errors: [],
    })
    renderWithLocale(<PseudonymsPage />)
    await convert('  hmac:key-1:user_oid:00  ')

    expect(mocks.resolve).toHaveBeenCalledWith('hmac:key-1:user_oid:00')
    expect(mocks.generate).not.toHaveBeenCalled()
    const link = await screen.findByRole('link', { name: 'View user' })
    expect(link.getAttribute('href')).toBe('/users/user-1')
  })

  it('says so when nothing existing matches', async () => {
    mocks.resolve.mockResolvedValue({
      data: { resolvePseudonym: { kind: 'SESSION', keyId: 'key-1', subjectId: null } },
      errors: [],
    })
    renderWithLocale(<PseudonymsPage />)
    await convert('hmac:key-1:session_oid:00')
    expect(await screen.findByText('No match')).toBeTruthy()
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
    await convert('user-1')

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
    await convert('nonsense')
    expect(await screen.findByText('Enter the ID of a user or session.')).toBeTruthy()
    await waitFor(() =>
      expect(screen.getByRole('textbox').getAttribute('aria-invalid')).toBe('true'),
    )
  })

  it('offers no conversion without the permission', () => {
    mocks.allowed = false
    renderWithLocale(<PseudonymsPage />)
    expect(screen.getByText('Pseudonyms are not available')).toBeTruthy()
    expect(screen.queryByRole('textbox')).toBeNull()
  })
})
