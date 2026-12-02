// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react'
import { renderToString } from 'react-dom/server'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { LoginStatusResponse } from '#/lib/identity-types'
import { MfaMethodPageView, type MfaMethodPageData } from '#/modules/mfa/pages/login-mfa-method-page'

vi.mock('#/components/auth-shell', () => ({
  AuthShell: ({ title, description, children }: { title: string; description: string; children: ReactNode }) => (
    <main><h1>{title}</h1><p>{description}</p>{children}</main>
  ),
}))

afterEach(cleanup)

function page(overrides: Partial<MfaMethodPageData> = {}): MfaMethodPageData {
  return {
    loginId: 'login-1',
    locale: 'zh-CN',
    uiLocales: 'zh-CN',
    csrfToken: 'csrf',
    status: {
      status: 'mfa_enrollment_required',
      enrollment_methods: ['passkey', 'otp'],
      requires_reauthentication: false,
    } as unknown as LoginStatusResponse,
    methods: ['passkey', 'otp'],
    restartRequired: false,
    restartUnavailable: false,
    ...overrides,
  }
}

describe('MfaMethodPageView', () => {
  it('links each offered method to its setup without JavaScript, passkey first', () => {
    const html = renderToString(<MfaMethodPageView data={page()} />)
    const container = document.createElement('div')
    container.innerHTML = html
    const links = Array.from(container.querySelectorAll('ul a'), (link) => link.getAttribute('href'))

    expect(links).toEqual([
      '/login/passkey-setup?login_id=login-1&ui_locales=zh-CN',
      '/login/mfa-setup?login_id=login-1&ui_locales=zh-CN',
    ])
    expect(container.querySelector('ul li:first-child')?.textContent).toContain('推荐')
  })

  it('tells a browser without JavaScript that a passkey needs it, and recommends it only with JavaScript', () => {
    const html = renderToString(<MfaMethodPageView data={page()} />)
    const container = document.createElement('div')
    container.innerHTML = html
    const [passkey, authenticator] = Array.from(container.querySelectorAll('ul li'))

    expect(passkey.querySelector('.no-js-only')?.textContent).toBe('通行密钥需要启用 JavaScript')
    expect(passkey.querySelector('.js-only')?.textContent).toBe('推荐')
    expect(authenticator.querySelector('.no-js-only, .js-only')).toBeNull()
  })

  it('offers a restart instead of the choice once the sign-in expired', () => {
    render(<MfaMethodPageView data={page({ restartRequired: true, methods: [] })} />)

    expect(screen.queryByRole('list')).toBeNull()
    expect(screen.getByRole('button', { name: '重新开始登录' })).toBeTruthy()
  })
})
