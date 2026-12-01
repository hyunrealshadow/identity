import { randomBytes, timingSafeEqual } from 'node:crypto'
import { getCookie, getRequest, setCookie } from '@tanstack/react-start/server'

import { isSameOriginPostRequest, isSecureRequest } from '#/lib/appearance.server'

export const INSTALL_CSRF_COOKIE_NAME = 'identity.install.csrf'
const VALID_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,}$/

export function ensureInstallCsrfToken() {
  const request = getRequest()
  const existing = getCookie(INSTALL_CSRF_COOKIE_NAME)
  if (existing && VALID_TOKEN_PATTERN.test(existing)) {
    return existing
  }
  const token = randomBytes(32).toString('base64url')
  setCookie(INSTALL_CSRF_COOKIE_NAME, token, {
    path: '/install',
    httpOnly: true,
    sameSite: 'lax',
    secure: isSecureRequest(request),
  })
  return token
}

function readCookieFromHeader(cookieHeader: string | null, name: string) {
  if (!cookieHeader) return undefined
  for (const part of cookieHeader.split(';')) {
    const trimmed = part.trim()
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    if (trimmed.slice(0, eq).trim() === name) {
      return decodeURIComponent(trimmed.slice(eq + 1).trim())
    }
  }
  return undefined
}

export function verifyInstallCsrf(request: Request, form: FormData): boolean {
  if (!isSameOriginPostRequest(request)) {
    return false
  }
  const cookieToken = readCookieFromHeader(
    request.headers.get('cookie'),
    INSTALL_CSRF_COOKIE_NAME,
  )
  const formToken = String(form.get('csrf_token') ?? '')
  if (
    !cookieToken ||
    !VALID_TOKEN_PATTERN.test(cookieToken) ||
    !VALID_TOKEN_PATTERN.test(formToken)
  ) {
    return false
  }
  const a = Buffer.from(cookieToken, 'utf8')
  const b = Buffer.from(formToken, 'utf8')
  return a.length === b.length && timingSafeEqual(a, b)
}
