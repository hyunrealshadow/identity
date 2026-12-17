import { createFileRoute } from '@tanstack/react-router'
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
  PasswordResetStatusResponse,
} from '#/lib/identity-types'
import { translate } from '#/lib/i18n'
import { requestLocale } from '#/lib/i18n.server'
import { consumeFormFlash } from '#/lib/responses.server'
import { loginPasswordResetPath } from '#/modules/auth/lib/login-navigation'
import { submitPasswordReset } from '#/modules/auth/lib/password-reset.server'
import { PasswordResetPageView } from '#/modules/auth/pages/login-reset-password-page'
import { loginExpiry, type LoginExpiry } from '#/modules/auth/lib/login-expiry'
import { LoginExpiredPageView } from '#/modules/auth/pages/login-expired-page'

interface PasswordResetSearch {
  login_id?: string
  /** The token of an emailed reset link. */
  token?: string
  ui_locales?: string
}

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

const loadPasswordResetPage = createServerFn({ method: 'GET' })
  .validator(
    (data: {
      loginId: string
      token?: string
      uiLocales?: string
    }) => data,
  )
  .handler(async ({ data }) => {
    const flash = consumeFormFlash(loginPasswordResetPath)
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
      linkError: undefined as string | undefined,
      expired: undefined as LoginExpiry | undefined,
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
      if (data.token && !flash) {
        try {
          await identityJson<PasswordResetStatusResponse>(
            '/api/auth/login/password-reset/check',
            {
              method: 'POST',
              csrfToken: page.csrfToken,
              body: { id: loginId, token: data.token },
            },
          )
        } catch (error) {
          if (isTerminalLoginError(error)) throw error
          page.linkError = errorMessage(error, locale)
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

export const Route = createFileRoute('/login/reset-password')({
  validateSearch: (search): PasswordResetSearch => ({
    login_id: optionalString(search.login_id),
    token: optionalString(search.token),
    ui_locales: optionalString(search.ui_locales),
  }),
  loaderDeps: ({ search }) => ({
    loginId: search.login_id ?? '',
    token: search.token,
    uiLocales: search.ui_locales,
  }),
  loader: ({ deps }) => loadPasswordResetPage({ data: deps }),
  server: {
    handlers: {
      POST: ({ request }) => submitPasswordReset(request),
    },
  },
  component: PasswordResetRoute,
})

function PasswordResetRoute() {
  const search = Route.useSearch()
  const data = Route.useLoaderData()
  if (data.expired) {
    return (
      <LoginExpiredPageView
        data={{ ...data, client: data.status?.client }}
        expiry={data.expired}
        action={loginPasswordResetPath}
      />
    )
  }
  return <PasswordResetPageView data={data} token={search.token} />
}
