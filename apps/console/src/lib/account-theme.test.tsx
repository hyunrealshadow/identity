import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { AccountThemeSync, themeFromAccount } from '#/lib/account-theme'
import { useLocale } from '#/lib/i18n'
import { applyTheme } from '#/lib/theme'
import { renderWithLocale } from '#/test/render'

type MockAccount = {
  id: string
  theme: string | null
  locale?: string | null
  zoneInfo?: string | null
}

const mocks = vi.hoisted(() => ({
  account: {
    current: { id: 'acc-1', theme: null, locale: null, zoneInfo: null } as MockAccount | null,
  },
  failure: { current: null as Error | null },
  requests: { current: 0 },
}))

vi.mock('#/lib/auth/context', () => ({
  useAuth: () => ({ status: 'authenticated', sessionVersion: 0 }),
}))

vi.mock('#/lib/graphql/use-graphql', () => ({
  useGraphQL: () => async () => {
    mocks.requests.current += 1
    if (mocks.failure.current) throw mocks.failure.current
    return { data: { account: mocks.account.current } }
  },
}))

/** Stub the OS preference and let a test switch it while the page is open. */
function stubSystemTheme(initialDark: boolean) {
  const listeners = new Set<() => void>()
  let dark = initialDark
  vi.stubGlobal('matchMedia', (query: string) => ({
    get matches() {
      return query.includes('prefers-color-scheme: dark') ? dark : false
    },
    media: query,
    onchange: null,
    addEventListener: (_type: string, listener: () => void) => {
      listeners.add(listener)
    },
    removeEventListener: (_type: string, listener: () => void) => {
      listeners.delete(listener)
    },
    dispatchEvent: () => false,
  }))
  return {
    setDark(next: boolean) {
      dark = next
      for (const listener of listeners) listener()
    },
  }
}

function isDark() {
  return document.documentElement.classList.contains('dark')
}

function LocaleStateProbe() {
  const { locale, timeZone } = useLocale()
  return <output data-testid="locale-state">{`${locale}|${timeZone}`}</output>
}

describe('account theme', () => {
  beforeEach(() => {
    mocks.account.current = { id: 'acc-1', theme: null, locale: null, zoneInfo: null }
    mocks.failure.current = null
    mocks.requests.current = 0
    document.documentElement.classList.remove('dark')
    delete document.documentElement.dataset.themePreference
  })

  it('maps only real preferences and treats everything else as the system', () => {
    expect(themeFromAccount('light')).toBe('light')
    expect(themeFromAccount('dark')).toBe('dark')
    expect(themeFromAccount(null)).toBe('system')
    expect(themeFromAccount('sepia')).toBe('system')
  })

  it('applies an explicit account preference and caches it for the next load', async () => {
    stubSystemTheme(false)
    mocks.account.current = { id: 'acc-1', theme: 'dark', locale: 'en-US', zoneInfo: 'UTC' }

    renderWithLocale(<AccountThemeSync />)

    await waitFor(() => expect(isDark()).toBe(true))
    expect(document.documentElement.dataset.themePreference).toBe('dark')
    expect(window.localStorage.getItem('identity-theme')).toBe('dark')
  })

  it('follows the system when the account has no preference and reacts to changes', async () => {
    const system = stubSystemTheme(true)
    mocks.account.current = { id: 'acc-1', theme: null, locale: null, zoneInfo: null }

    renderWithLocale(<AccountThemeSync />)

    await waitFor(() => expect(document.documentElement.dataset.themePreference).toBe('system'))
    expect(isDark()).toBe(true)

    act(() => system.setDark(false))
    expect(isDark()).toBe(false)

    act(() => system.setDark(true))
    expect(isDark()).toBe(true)
  })

  it('syncs locale and zoneInfo alongside theme initially and on window focus refetch', async () => {
    stubSystemTheme(false)
    mocks.account.current = {
      id: 'acc-1',
      theme: 'light',
      locale: 'zh-CN',
      zoneInfo: 'Asia/Tokyo',
    }

    renderWithLocale(
      <>
        <AccountThemeSync />
        <LocaleStateProbe />
      </>,
    )

    await waitFor(() => expect(screen.getByTestId('locale-state').textContent).toBe('zh-CN|Asia/Tokyo'))
    expect(isDark()).toBe(false)
    expect(mocks.requests.current).toBe(1)

    mocks.account.current = {
      id: 'acc-1',
      theme: 'dark',
      locale: 'en-US',
      zoneInfo: 'Europe/Paris',
    }
    act(() => {
      fireEvent(window, new Event('visibilitychange'))
    })

    await waitFor(() =>
      expect(screen.getByTestId('locale-state').textContent).toBe('en-US|Europe/Paris'),
    )
    await waitFor(() => expect(isDark()).toBe(true))
    expect(mocks.requests.current).toBe(2)
  })

  it('keeps the current theme when the account read fails', async () => {
    stubSystemTheme(true)
    applyTheme('light')
    mocks.failure.current = new Error('user.read is missing from the session')

    renderWithLocale(<AccountThemeSync />)

    await waitFor(() => expect(mocks.requests.current).toBeGreaterThan(0))
    expect(isDark()).toBe(false)
    expect(document.documentElement.dataset.themePreference).toBe('light')
    expect(window.localStorage.getItem('identity-theme')).toBeNull()
  })
})
