import { translate, type Locale } from '#/lib/i18n'
import type { LoginStatusResponse } from '#/lib/identity-types'
import { loginMfaMethodDestination } from '#/modules/auth/lib/login-navigation'

/**
 * Leads back to the second-factor choice from one method's setup, when the
 * sign-in offers more than one. A plain link, so it works without JavaScript.
 */
export function EnrollmentMethodSwitch({ status, loginId, uiLocales, locale }: {
  status?: LoginStatusResponse
  loginId: string
  uiLocales?: string
  locale: Locale
}) {
  if ((status?.enrollment_methods?.length ?? 0) < 2 || !loginId) return null
  return (
    <p className="mt-6 text-center text-sm">
      <a href={loginMfaMethodDestination(loginId, uiLocales)} className="link-underline font-medium">
        {translate(locale, 'mfaMethodChooseAnother')}
      </a>
    </p>
  )
}
