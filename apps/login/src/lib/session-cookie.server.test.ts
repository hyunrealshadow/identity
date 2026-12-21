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

const openChunked = () =>
  createSessionCookie<{ token?: string }>({
    name: '__Host-login.mfa-enrollment', password: '22'.repeat(32), maxAge: 60, maxChunks: 3,
  })

it('spreads an oversized value over chunk cookies and reads it back whole', () => {
  const token = 'y'.repeat(5000)
  openChunked().update({ token })
  const written = new Map(cookies.set.mock.calls.map(([name, value]) => [name as string, value as string]))
  expect([...written.keys()]).toEqual(['__Host-login.mfa-enrollment', '__Host-login.mfa-enrollment.1'])
  for (const [name, value] of written) expect(name.length + value.length).toBeLessThanOrEqual(4096)
  expect(cookies.delete).toHaveBeenCalledWith('__Host-login.mfa-enrollment.2', expect.anything())

  cookies.get.mockImplementation((name: string) => written.get(name))
  expect(openChunked().data.token).toBe(token)
})

it('treats a value with a lost chunk as absent', () => {
  openChunked().update({ token: 'z'.repeat(5000) })
  const first = cookies.set.mock.calls[0][1] as string
  cookies.get.mockImplementation((name: string) => (name === '__Host-login.mfa-enrollment' ? first : undefined))
  expect(openChunked().data.token).toBeUndefined()
})

it('still refuses a value beyond its chunks', () => {
  expect(() => openChunked().update({ token: 'w'.repeat(13000) })).toThrow(SessionCookieTooLargeError)
  expect(cookies.set).not.toHaveBeenCalled()
})

it('clears every chunk', () => {
  openChunked().clear()
  expect(cookies.delete.mock.calls.map(([name]) => name)).toEqual([
    '__Host-login.mfa-enrollment', '__Host-login.mfa-enrollment.1', '__Host-login.mfa-enrollment.2',
  ])
})
