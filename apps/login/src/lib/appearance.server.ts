import { deleteCookie, getCookie, setCookie } from '@tanstack/react-start/server'

import { isThemePreference, safeAppearanceReturnTo, type ThemePreference } from './appearance'
import { forwardedProtoIsHttps } from './upstream-https'

export const THEME_COOKIE_NAME = 'identity-theme'

export function requestExpectedOrigin(request: Request) {
  const url = new URL(request.url)
  const forwardedHost = request.headers.get('x-forwarded-host')?.split(',').at(-1)?.trim()
  const host = forwardedHost || request.headers.get('host')?.trim() || url.host
  const protoHeader = request.headers
    .get('x-forwarded-proto')
    ?.split(',')
    .at(-1)
    ?.trim()
    .toLowerCase()
  const protocol =
    protoHeader === 'https' || protoHeader === 'http'
      ? `${protoHeader}:`
      : forwardedProtoIsHttps(request.headers)
        ? 'https:'
        : url.protocol
  return `${protocol}//${host}`
}

export function isSameOriginPostRequest(request: Request) {
  const expectedOrigin = requestExpectedOrigin(request)
  const origin = request.headers.get('origin')?.trim()
  if (origin) {
    return origin === expectedOrigin
  }
  const fetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase()
  if (fetchSite && fetchSite !== 'same-origin') {
    return false
  }
  const referer = request.headers.get('referer')?.trim()
  if (referer) {
    try {
      return new URL(referer).origin === expectedOrigin
    } catch {
      return false
    }
  }
  return fetchSite === 'same-origin'
}

export async function handleAppearancePost(request: Request): Promise<Response> {
  if (!isSameOriginPostRequest(request)) {
    return new Response('Forbidden', { status: 403 })
  }
  const form = await request.formData()
  const theme = form.get('theme')
  if (isThemePreference(theme)) storeAnonymousThemePreference(theme, request)
  return new Response(null, {
    status: 303,
    headers: {
      location: safeAppearanceReturnTo(request.url, form.get('return_to')),
    },
  })
}

export function isSecureRequest(request?: Request) {
  if (!request) return true
  try {
    if (new URL(request.url).protocol === 'https:') return true
  } catch {
    // Malformed URL falls back to forwarded proto check.
  }
  return forwardedProtoIsHttps(request.headers)
}

export function anonymousThemePreference(): ThemePreference | undefined {
  const value = getCookie(THEME_COOKIE_NAME)
  return isThemePreference(value) && value !== 'system' ? value : undefined
}

export function storeAnonymousThemePreference(theme: ThemePreference, request?: Request) {
  if (theme === 'system') {
    deleteCookie(THEME_COOKIE_NAME, { path: '/' })
    return
  }

  setCookie(THEME_COOKIE_NAME, theme, {
    path: '/',
    maxAge: 60 * 60 * 24 * 365,
    sameSite: 'lax',
    secure: isSecureRequest(request),
  })
}
