import { formLocale } from '#/lib/i18n.server'
import { restartLoginResponse, switchLoginResponse } from '#/modules/auth/lib/login-method.server'
import { loginMfaMethodDestination, loginMfaMethodPath } from '#/modules/auth/lib/login-navigation'

function optionalString(value: unknown) {
  return typeof value === 'string' ? value : undefined
}

/**
 * Handle the native form posts of the second-factor choice: leave the flow by
 * switching account or restarting an expired sign-in. Choosing a method is a
 * plain link to its setup page.
 */
export async function submitLoginMfaMethod(request: Request) {
  const form = await request.formData()
  const intent = String(form.get('intent') ?? '')
  const loginId = String(form.get('login_id') ?? '')
  const csrfToken = String(form.get('csrf_token') ?? '')
  const locale = formLocale(request, form.get('ui_locales'))
  const uiLocales = optionalString(form.get('ui_locales'))
  const context = { pathname: loginMfaMethodPath, loginId, csrfToken, locale, uiLocales }

  if (intent === 'restart') {
    return restartLoginResponse(request, {
      ...context,
      destination: loginMfaMethodDestination(loginId, uiLocales),
    })
  }
  return switchLoginResponse(request, context)
}
