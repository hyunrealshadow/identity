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
  RegistrationCheckResponse,
} from '#/lib/identity-types'
import { translate } from '#/lib/i18n'
import { requestLocale } from '#/lib/i18n.server'
import { consumeFormFlash } from '#/lib/responses.server'
import { loginRegisterPath } from '#/modules/auth/lib/login-navigation'
import { submitRegistration } from '#/modules/auth/lib/registration.server'
import { RegisterPageView } from '#/modules/auth/pages/login-register-page'
import { loginExpiry, type LoginExpiry } from '#/modules/auth/lib/login-expiry'
import { LoginExpiredPageView } from '#/modules/auth/pages/login-expired-page'

interface RegisterSearch {
  login_id?: string
  /** The token of an emailed registration link. */
  token?: string
  ui_locales?: string
}

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

const loadRegisterPage = createServerFn({ method: 'GET' })
  .validator(
    (data: {
      loginId: string
      token?: string
      uiLocales?: string
    }) => data,
  )
  .handler(async ({ data }) => {
    const flash = consumeFormFlash(loginRegisterPath)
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
      values: flash?.values ?? {},
      linkEmail: undefined as string | undefined,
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
      if (data.token) {
        try {
          const link = await identityJson<RegistrationCheckResponse>(
            '/api/auth/login/registration/check',
            {
              method: 'POST',
              csrfToken: page.csrfToken,
              body: { id: loginId, token: data.token },
            },
          )
          page.linkEmail = link.email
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

/**
 * Create an account from the identifier step. The address comes first: an
 * emailed link verifies it, and only then are a username and password
 * chosen. The page says the same thing whether or not the address already
 * has an account.
 */
export const Route = createFileRoute('/login/register')({
  validateSearch: (search): RegisterSearch => ({
    login_id: optionalString(search.login_id),
    token: optionalString(search.token),
    ui_locales: optionalString(search.ui_locales),
  }),
  loaderDeps: ({ search }) => ({
    loginId: search.login_id ?? '',
    token: search.token,
    uiLocales: search.ui_locales,
  }),
  loader: ({ deps }) => loadRegisterPage({ data: deps }),
  headers: () => ({
    'Cache-Control': 'no-store',
    // A link's token is in this page's address; never pass it on.
    'Referrer-Policy': 'no-referrer',
  }),
  server: {
    handlers: {
      POST: ({ request }) => submitRegistration(request),
    },
  },
  component: RegisterRoute,
})

function RegisterRoute() {
  const search = Route.useSearch()
  const data = Route.useLoaderData()
  if (data.expired) {
    return (
      <LoginExpiredPageView
        data={{ ...data, client: data.status?.client }}
        expiry={data.expired}
        action={loginRegisterPath}
      />
    )
  }
  return <RegisterPageView data={data} token={search.token} />
}
