import { createFileRoute, redirect } from '@tanstack/react-router'
import { createServerFn } from '@tanstack/react-start'

import {
  errorMessage,
  identityJson,
  isTerminalLoginError,
  terminalLoginExpiry,
} from '#/lib/identity.server'
import type {
  ActiveAccountsResponse,
  LoginStatusResponse,
} from '#/lib/identity-types'
import { translate } from '#/lib/i18n'
import { requestLocale } from '#/lib/i18n.server'
import { consumeFormFlash } from '#/lib/responses.server'
import { withUiLocales } from '#/lib/ui-locale'
import {
  loginChallengeDestination,
  loginPasswordChangePath,
} from '#/modules/auth/lib/login-navigation'
import { submitPasswordChange } from '#/modules/auth/lib/password-change.server'
import { PasswordChangePageView } from '#/modules/auth/pages/login-change-password-page'
import { loginExpiry, type LoginExpiry } from '#/modules/auth/lib/login-expiry'
import { LoginExpiredPageView } from '#/modules/auth/pages/login-expired-page'

interface PasswordChangeSearch {
  login_id?: string
  ui_locales?: string
}

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

const loadPasswordChangePage = createServerFn({ method: 'GET' })
  .validator(
    (data: { loginId: string; uiLocales?: string }) => data,
  )
  .handler(async ({ data }) => {
    const flash = consumeFormFlash(loginPasswordChangePath)
    const loginId = data.loginId || flash?.values.login_id || ''
    const uiLocales = data.uiLocales ?? ''
    const locale = requestLocale(uiLocales.split(' '))
    const page = {
      status: undefined as LoginStatusResponse | undefined,
      csrfToken: '',
      loginId,
      locale,
      uiLocales,
      error: flash?.fields ? undefined : flash?.message,
      fields: flash?.fields ?? {},
      expired: undefined as LoginExpiry | undefined,
      redirectTo: undefined as string | undefined,
    }
    if (!loginId) {
      return { ...page, error: page.error ?? translate(locale, 'missingLogin') }
    }
    try {
      page.csrfToken = (
        await identityJson<ActiveAccountsResponse>('/api/auth/sessions/active')
      ).csrf_token
      page.status = await identityJson<LoginStatusResponse>(
        `/api/auth/login/${encodeURIComponent(loginId)}`,
      )
      page.expired = loginExpiry(page.status)
      if (page.expired) return page
      if (page.status.status !== 'password_change_required') {
        const search = new URLSearchParams({ login_id: loginId })
        if (uiLocales) search.set('ui_locales', uiLocales)
        return {
          ...page,
          redirectTo:
            page.status.continue_uri ??
            page.status.challenge_uri ??
            ((page.status.status === 'mfa_required' ||
              page.status.status === 'identifier_verified') &&
            page.status.preferred_credential_type
              ? loginChallengeDestination(
                  loginId,
                  page.status.preferred_credential_type,
                  uiLocales,
                )
              : `/login?${search}`),
        }
      }
      return page
    } catch (error) {
      if (isTerminalLoginError(error)) {
        return { ...page, expired: terminalLoginExpiry(error) }
      }
      return { ...page, error: page.error ?? errorMessage(error, locale) }
    }
  })

export const Route = createFileRoute('/login/change-password')({
  validateSearch: (search): PasswordChangeSearch => ({
    login_id: optionalString(search.login_id),
    ui_locales: optionalString(search.ui_locales),
  }),
  loaderDeps: ({ search }) => ({
    loginId: search.login_id ?? '',
    uiLocales: search.ui_locales,
  }),
  loader: async ({ deps }) => {
    const page = await loadPasswordChangePage({ data: deps })
    if (page.redirectTo) {
      throw redirect({
        href: withUiLocales(page.redirectTo, page.uiLocales),
        reloadDocument: true,
      })
    }
    return page
  },
  server: {
    handlers: {
      POST: ({ request }) => submitPasswordChange(request),
    },
  },
  component: PasswordChangeRoute,
})

function PasswordChangeRoute() {
  const data = Route.useLoaderData()
  if (data.expired) {
    return (
      <LoginExpiredPageView
        data={{ ...data, client: data.status?.client }}
        expiry={data.expired}
        action={loginPasswordChangePath}
      />
    )
  }
  return <PasswordChangePageView data={data} />
}
