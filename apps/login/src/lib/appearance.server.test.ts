import { describe, expect, it, vi } from 'vitest'

vi.mock('@tanstack/react-start/server', () => ({
  deleteCookie: vi.fn(),
  getCookie: vi.fn(),
  setCookie: vi.fn(),
}))

import { handleAppearancePost, isSecureRequest } from './appearance.server'

describe('isSecureRequest', () => {
  it('treats local HTTP without forwarded HTTPS as insecure and HTTPS or forwarded HTTPS as secure', () => {
    expect(isSecureRequest(new Request('http://localhost:3000/appearance'))).toBe(false)
    expect(isSecureRequest(new Request('https://login.example.com/appearance'))).toBe(true)
    expect(
      isSecureRequest(
        new Request('http://localhost:3000/appearance', {
          headers: { 'x-forwarded-proto': 'https' },
        }),
      ),
    ).toBe(true)
  })
})

describe('handleAppearancePost', () => {
  it('rejects cross-origin POST requests', async () => {
    const body = new URLSearchParams({ theme: 'dark', return_to: '/login' })
    const response = await handleAppearancePost(
      new Request('https://login.example.com/appearance', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://attacker.example',
        },
        body,
      }),
    )
    expect(response.status).toBe(403)
  })

  it('redirects same-origin POST safely and blocks protocol-relative pathnames', async () => {
    const body = new URLSearchParams({
      theme: 'dark',
      return_to: 'https://login.example.com//evil.com',
    })
    const response = await handleAppearancePost(
      new Request('https://login.example.com/appearance', {
        method: 'POST',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
          origin: 'https://login.example.com',
        },
        body,
      }),
    )
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toBe('/login')
  })
})
