import { AuthErrorCode, AuthorizeErrorCode } from '@identity/graphql-access'
import { withUiLocales } from '#/lib/ui-locale'
import {
  errorMessage,
  IdentityApiError,
  identityJson,
  isTerminalLoginError,
  LocalizedError,
} from '#/lib/identity.server'
import type {
  ChallengeResponse,
  EmailCodeResponse,
  RestartLoginResponse,
  SwitchLoginResponse,
} from '#/lib/identity-types'
import { formErrorResponse, formValidationErrorResponse, navigationResponse } from '#/lib/responses.server'
import { translate, type Locale } from '#/lib/i18n'
import { formLocale } from '#/lib/i18n.server'
import {
  loginChallengeDestination,
  loginCredentialType,
  loginMethodPath,
  loginEnrollmentDestination,
} from '#/modules/auth/lib/login-navigation'

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

export async function submitLoginMethod(request: Request, method: string) {
  const credentialType = loginCredentialType(method)
  if (!credentialType) return new Response(null, { status: 404 })
  const pathname = loginMethodPath(credentialType)
  const form = await request.formData()
  const intent = String(form.get('intent') ?? '')
  const loginId = String(form.get('login_id') ?? '')
  const credential = String(
    form.get('credential') ?? form.get('totp') ?? form.get('otp') ?? '',
  )
  const csrfToken = String(form.get('csrf_token') ?? '')
  const locale = formLocale(request, form.get('ui_locales'))
  const uiLocales = optionalString(form.get('ui_locales'))

  if (intent === 'restart') {
    return restartLoginResponse(request, {
      pathname,
      loginId,
      csrfToken,
      locale,
      uiLocales,
      destination: loginChallengeDestination(loginId, credentialType, uiLocales),
    })
  }

  if (intent === 'switch') {
    return switchLoginResponse(request, { pathname, loginId, csrfToken, locale, uiLocales })
  }

  if (intent === 'send' && credentialType === 'email_otp') {
    return sendEmailCodeResponse(request, { pathname, loginId, csrfToken, locale, uiLocales })
  }

  if (!loginId || !credential) {
    return formErrorResponse(
      request,
      pathname,
      translate(locale, 'challengeRequired'),
      { login_id: loginId, ui_locales: uiLocales },
      loginId ? 'credential' : undefined,
      loginChallengeDestination(loginId, credentialType, uiLocales),
    )
  }

  try {
    const result = await identityJson<ChallengeResponse>(
      '/api/auth/login/challenge',
      {
        method: 'POST',
        csrfToken,
        body: {
          id: loginId,
          credential_type: credentialType,
          credential,
        },
      },
    )

    if (result.status === 'mfa_enrollment_required') {
      return navigationResponse(
        request,
        loginEnrollmentDestination(loginId, result.enrollment_methods, uiLocales),
      )
    }

    if (result.status === 'mfa_required') {
      return navigationResponse(
        request,
        loginChallengeDestination(loginId, result.preferred_credential_type ?? 'otp', uiLocales),
      )
    }

    if (!result.continue_uri) {
      throw new LocalizedError(translate(locale, 'continuationMissing'))
    }
    return navigationResponse(request, withUiLocales(result.continue_uri, uiLocales))
  } catch (error) {
    if (isTerminalLoginError(error)) {
      return terminalLoginResponse(request, error, {
        pathname,
        locale,
        values: { login_id: loginId, ui_locales: uiLocales },
        destination: loginChallengeDestination(loginId, credentialType, uiLocales),
      })
    }
    const values = {
      login_id: loginId,
      ui_locales: uiLocales,
    }
    if (error instanceof IdentityApiError && error.fields.length > 0) {
      return formValidationErrorResponse(
        request,
        pathname,
        error.message,
        values,
        Object.fromEntries(
          error.fields.map((fieldError) => [
            fieldError.field,
            fieldError.message,
          ]),
        ),
        loginChallengeDestination(loginId, credentialType, uiLocales),
      )
    }
    return formErrorResponse(
      request,
      pathname,
      errorMessage(error, locale),
      values,
      undefined,
      loginChallengeDestination(loginId, credentialType, uiLocales),
    )
  }
}

/** Email a sign-in code and link, then show the code entry. */
async function sendEmailCodeResponse(
  request: Request,
  { pathname, loginId, csrfToken, locale, uiLocales }: LoginFormContext,
) {
  const destination = loginChallengeDestination(loginId, 'email_otp', uiLocales)
  try {
    await identityJson<EmailCodeResponse>('/api/auth/login/email-code', {
      method: 'POST',
      csrfToken,
      body: { id: loginId, locales: [locale] },
    })
    return navigationResponse(request, destination)
  } catch (error) {
    if (isTerminalLoginError(error)) {
      return terminalLoginResponse(request, error, {
        pathname,
        locale,
        values: { login_id: loginId, ui_locales: uiLocales },
        destination: loginChallengeDestination(loginId, 'email_otp', uiLocales),
      })
    }
    return formErrorResponse(
      request,
      pathname,
      errorMessage(error, locale),
      { login_id: loginId, ui_locales: uiLocales },
      undefined,
      destination,
    )
  }
}

interface LoginFormContext {
  pathname: string
  loginId: string
  csrfToken: string
  locale: Locale
  uiLocales?: string
}

/**
 * Answer a submission the login can no longer take. An expired login needs no
 * message: the step it returns to shows the expiry and the way forward.
 */
export function terminalLoginResponse(
  request: Request,
  error: unknown,
  {
    pathname,
    locale,
    values,
    destination,
  }: {
    pathname: string
    locale: Locale
    values: Record<string, string | undefined>
    destination: string
  },
) {
  if (error instanceof IdentityApiError && error.code === AuthErrorCode.LoginExpired) {
    return navigationResponse(request, destination)
  }
  return formErrorResponse(
    request,
    pathname,
    errorMessage(error, locale),
    values,
    undefined,
    destination,
  )
}

/** Replace an expired login with a fresh one for the same authorization. */
export async function restartLoginResponse(
  request: Request,
  {
    pathname,
    loginId,
    csrfToken,
    locale,
    uiLocales,
    destination,
  }: LoginFormContext & {
    /** The step to show again, which tells what is still possible. */
    destination: string
  },
) {
  if (!loginId) {
    return formErrorResponse(
      request,
      pathname,
      translate(locale, 'missingLoginShort'),
      {},
    )
  }
  try {
    const result = await identityJson<RestartLoginResponse>(
      '/api/auth/login/restart',
      {
        method: 'POST',
        csrfToken,
        body: { id: loginId },
      },
    )
    const search = new URLSearchParams({ login_id: result.id })
    if (uiLocales) search.set('ui_locales', uiLocales)
    return navigationResponse(request, `/login?${search}`)
  } catch (error) {
    if (
      error instanceof IdentityApiError &&
      error.code === AuthorizeErrorCode.InteractionUnavailable
    ) {
      return navigationResponse(request, destination)
    }
    return formErrorResponse(
      request,
      pathname,
      errorMessage(error, locale),
      { login_id: loginId, ui_locales: uiLocales },
      undefined,
      destination,
    )
  }
}

/** Roll an unfinished login back to identifier entry for another account. */
export async function switchLoginResponse(
  request: Request,
  { pathname, loginId, csrfToken, locale, uiLocales }: LoginFormContext,
) {
  try {
    const result = await identityJson<SwitchLoginResponse>(
      '/api/auth/login/switch',
      {
        method: 'POST',
        csrfToken,
        body: { id: loginId },
      },
    )
    const search = new URLSearchParams({
      login_id: result.id,
      no_accounts: '1',
    })
    if (uiLocales) search.set('ui_locales', uiLocales)
    return navigationResponse(request, `/login?${search}`)
  } catch (error) {
    return formErrorResponse(
      request,
      pathname,
      errorMessage(error, locale),
      {
        login_id: loginId,
        ui_locales: uiLocales,
      },
    )
  }
}
