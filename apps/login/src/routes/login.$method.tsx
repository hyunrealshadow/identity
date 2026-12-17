import { createFileRoute, notFound, redirect } from '@tanstack/react-router'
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
import { submitLoginMethod } from '#/modules/auth/lib/login-method.server'
import {
  loginChallengeDestination,
  loginCredentialType,
  loginMethodPath,
} from '#/modules/auth/lib/login-navigation'
import {
  ChallengePageView,
  type ChallengeSearch,
} from '#/modules/auth/pages/login-challenge-page'
import { loginExpiry } from '#/modules/auth/lib/login-expiry'
import { LoginExpiredPageView } from '#/modules/auth/pages/login-expired-page'

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

const loadChallengePage = createServerFn({ method: 'GET' })
  .validator(
    (data: {
      loginId: string
      method: string
      uiLocales?: string
    }) => data,
  )
  .handler(async ({ data }) => {
    const credentialType = loginCredentialType(data.method)
    if (!credentialType) throw notFound()
    const flash = consumeFormFlash(loginMethodPath(credentialType))
    const loginId = data.loginId || flash?.values.login_id || ''
    const uiLocales = data.uiLocales ?? ''
    const credentialError =
      flash?.fields?.credential ??
      (flash?.field === 'credential' ? flash.message : undefined)
    const pageError = credentialError ? undefined : flash?.message

    if (!loginId) {
      const locale = requestLocale(uiLocales.split(' '))
      return {
        status: undefined,
        csrfToken: '',
        loginId,
        locale,
        uiLocales,
        error: pageError ?? translate(locale, 'missingLogin'),
        fieldError: credentialError,
        expired: undefined,
      }
    }

    let csrfToken = ''
    try {
      const active = await identityJson<ActiveAccountsResponse>(
        '/api/auth/sessions/active',
      )
      csrfToken = active.csrf_token
      const status = await identityJson<LoginStatusResponse>(
        `/api/auth/login/${encodeURIComponent(loginId)}`,
      )
      const locale = requestLocale(uiLocales.split(' '))
      return {
        status,
        csrfToken,
        loginId,
        locale,
        uiLocales,
        error: pageError,
        fieldError: credentialError,
        expired: loginExpiry(status),
      }
    } catch (error) {
      if (isTerminalLoginError(error)) {
        const locale = requestLocale(uiLocales.split(' '))
        return {
          status: undefined,
          csrfToken,
          loginId,
          locale,
          uiLocales,
          error: pageError,
          fieldError: undefined,
          expired: terminalLoginExpiry(error),
        }
      }
      const locale = requestLocale(uiLocales.split(' '))
      return {
        status: undefined,
        csrfToken: '',
        loginId,
        locale,
        uiLocales,
        error: pageError ?? errorMessage(error, locale),
        fieldError: credentialError,
        expired: undefined,
      }
    }
  })

export const Route = createFileRoute('/login/$method')({
  validateSearch: (search): ChallengeSearch => ({
    login_id: optionalString(search.login_id),
    token: optionalString(search.token),
    error: optionalString(search.error),
    notice: optionalString(search.notice),
    ui_locales: optionalString(search.ui_locales),
  }),
  loaderDeps: ({ search }) => ({
    loginId: search.login_id ?? '',
    uiLocales: search.ui_locales,
  }),
  loader: async ({ deps, params }) => {
    if (!loginCredentialType(params.method)) throw notFound()
    const page = await loadChallengePage({
      data: { ...deps, method: params.method },
    })
    if (page.expired) return page
    if (
      page.status?.status === 'password_change_required' &&
      page.status.challenge_uri
    ) {
      throw redirect({
        href: withUiLocales(page.status.challenge_uri, page.uiLocales),
      })
    }
    if (
      params.method === 'password' &&
      page.status &&
      !page.status.credential_types.includes('password') &&
      page.status.preferred_credential_type
    ) {
      throw redirect({
        href: loginChallengeDestination(
          page.loginId,
          page.status.preferred_credential_type,
          page.uiLocales,
        ),
      })
    }
    return page
  },
  server: {
    handlers: {
      POST: ({ request, params }) => submitLoginMethod(request, params.method),
    },
  },
  component: ChallengePage,
})

function ChallengePage() {
  const search = Route.useSearch()
  const data = Route.useLoaderData()
  const credentialType = loginCredentialType(Route.useParams().method)!
  if (data.expired) {
    return (
      <LoginExpiredPageView
        data={{ ...data, client: data.status?.client }}
        expiry={data.expired}
        action={loginMethodPath(credentialType)}
      />
    )
  }
  return (
    <ChallengePageView
      data={data}
      search={search}
      credentialType={credentialType}
    />
  )
}
