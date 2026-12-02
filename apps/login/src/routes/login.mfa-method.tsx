import { createFileRoute, redirect } from '@tanstack/react-router'
import { createServerFn } from '@tanstack/react-start'

import { errorMessage, identityJson, isTerminalLoginError } from '#/lib/identity.server'
import type {
  ActiveAccountsResponse,
  EnrollmentMethod,
  LoginStatusResponse,
} from '#/lib/identity-types'
import { translate } from '#/lib/i18n'
import { requestLocale } from '#/lib/i18n.server'
import { consumeFormFlash } from '#/lib/responses.server'
import { withUiLocales } from '#/lib/ui-locale'
import {
  loginChallengeDestination,
  loginEnrollmentDestination,
  loginMfaMethodPath,
} from '#/modules/auth/lib/login-navigation'
import { submitLoginMfaMethod } from '#/modules/mfa/lib/login-mfa-method.server'
import { MfaMethodPageView } from '#/modules/mfa/pages/login-mfa-method-page'

interface MfaMethodSearch {
  login_id?: string
  restart?: string
  ui_locales?: string
}

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

const loadMfaMethodPage = createServerFn({ method: 'GET' })
  .validator((data: { loginId: string; restart?: string; uiLocales?: string }) => data)
  .handler(async ({ data }) => {
    const flash = consumeFormFlash(loginMfaMethodPath)
    const loginId = data.loginId || flash?.values.login_id || ''
    const uiLocales = data.uiLocales ?? ''
    const locale = requestLocale(uiLocales.split(' '))
    const page = {
      loginId,
      locale,
      uiLocales,
      csrfToken: '',
      status: undefined as LoginStatusResponse | undefined,
      methods: [] as Array<EnrollmentMethod>,
      error: flash?.message,
      restartRequired: false,
      restartUnavailable: false,
      redirectTo: undefined as string | undefined,
    }
    if (!loginId) return { ...page, error: page.error ?? translate(locale, 'missingLogin') }

    try {
      const active = await identityJson<ActiveAccountsResponse>('/api/auth/sessions/active')
      page.csrfToken = active.csrf_token
      if (data.restart === 'required' || data.restart === 'unavailable') {
        const restartUnavailable = data.restart === 'unavailable'
        return {
          ...page,
          restartRequired: true,
          restartUnavailable,
          error:
            page.error ??
            translate(
              locale,
              restartUnavailable ? 'authorizationRestartUnavailable' : 'challengeExpiredDescription',
            ),
        }
      }
      const status = await identityJson<LoginStatusResponse>(
        `/api/auth/login/${encodeURIComponent(loginId)}`,
      )
      page.status = status
      if (status.status === 'expired') {
        return {
          ...page,
          restartRequired: true,
          error: translate(locale, 'challengeExpiredDescription'),
        }
      }
      const methods = status.enrollment_methods ?? []
      if (status.status !== 'mfa_enrollment_required' || methods.length < 2) {
        // Nothing to choose: the interaction moved on, or allows one method.
        const search = new URLSearchParams({ login_id: loginId })
        if (uiLocales) search.set('ui_locales', uiLocales)
        return {
          ...page,
          redirectTo:
            status.continue_uri ??
            (status.status === 'mfa_enrollment_required'
              ? loginEnrollmentDestination(loginId, methods, uiLocales)
              : undefined) ??
            (status.status === 'mfa_required' && status.preferred_credential_type
              ? loginChallengeDestination(loginId, status.preferred_credential_type, uiLocales)
              : `/login?${search}`),
        }
      }
      return { ...page, methods }
    } catch (error) {
      if (isTerminalLoginError(error)) {
        return {
          ...page,
          restartRequired: true,
          error: page.error ?? translate(locale, 'challengeExpiredDescription'),
        }
      }
      return { ...page, error: page.error ?? errorMessage(error, locale) }
    }
  })

export const Route = createFileRoute('/login/mfa-method')({
  validateSearch: (search): MfaMethodSearch => ({
    login_id: optionalString(search.login_id),
    restart: optionalString(search.restart),
    ui_locales: optionalString(search.ui_locales),
  }),
  loaderDeps: ({ search }) => ({
    loginId: search.login_id ?? '',
    restart: search.restart,
    uiLocales: search.ui_locales,
  }),
  loader: async ({ deps }) => {
    const page = await loadMfaMethodPage({ data: deps })
    if (page.redirectTo) {
      throw redirect({
        href: withUiLocales(page.redirectTo, deps.uiLocales),
        reloadDocument: true,
      })
    }
    return page
  },
  server: {
    handlers: {
      POST: ({ request }) => submitLoginMfaMethod(request),
    },
  },
  component: MfaMethodRoute,
})

function MfaMethodRoute() {
  return <MfaMethodPageView data={Route.useLoaderData()} />
}
