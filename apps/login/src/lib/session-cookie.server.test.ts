import { beforeEach, expect, it, vi } from 'vitest'

const cookies = vi.hoisted(() => ({ set: vi.fn(), get: vi.fn(), delete: vi.fn() }))
vi.mock('@tanstack/react-start/server', () => ({
  setCookie: cookies.set,
  getCookie: cookies.get,
  deleteCookie: cookies.delete,
}))

import { createSessionCookie, SessionCookieTooLargeError } from './session-cookie.server'

const open = () =>
  createSessionCookie<{ token?: string }>({
    name: '__Host-login.account', password: '11'.repeat(32), maxAge: 60,
  })

beforeEach(() => vi.clearAllMocks())

it('refuses a value the browser would silently drop', () => {
  const session = open()
  expect(() => session.update({ token: 'x'.repeat(4000) })).toThrow(SessionCookieTooLargeError)
  expect(cookies.set).not.toHaveBeenCalled()
  expect(session.data.token).toBeUndefined()
})

it('writes a value within the limit', () => {
  open().update({ token: 'x'.repeat(2000) })
  const [name, value] = cookies.set.mock.calls[0] as [string, string]
  expect(name.length + value.length).toBeLessThanOrEqual(4096)
  cookies.get.mockReturnValue(value)
  expect(open().data.token).toBe('x'.repeat(2000))
})
