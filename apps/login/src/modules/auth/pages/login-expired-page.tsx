import { buttonVariants } from '@unrealshadow/ui-kit/components/button'
import { Clock } from 'lucide-react'

import { AuthShell } from '#/components/auth-shell'
import { ErrorAlert } from '#/components/form-alert'
import { ProgressiveForm } from '#/components/progressive-form'
import { SubmitButton } from '#/components/submit-button'
import type { LoginClientDisplay } from '#/lib/identity-types'
import { translate, type Locale } from '#/lib/i18n'
import { LoginClient, webUrl } from '#/modules/auth/components/login-client'
import type { LoginExpiry } from '#/modules/auth/lib/login-expiry'

export interface LoginExpiredPageData {
  client?: LoginClientDisplay
  csrfToken: string
  loginId: string
  locale: Locale
  uiLocales: string
  error?: string
}

/**
 * What every sign-in step shows once the sign-in ran out of time. It offers
 * the one way forward that works: restarting here while the authorization
 * request is open, otherwise going back to the application.
 */
export function LoginExpiredPageView({
  data,
  expiry,
  action,
}: {
  data: LoginExpiredPageData
  expiry: LoginExpiry
  action: string
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(data.locale, key)
  const signInAgain = webUrl(expiry.signInAgainUri)

  return (
    <AuthShell
      lang={data.locale}
      locale={data.locale}
      showPreferences
      iconTone="warning"
      titleIcon={<Clock className="size-6" aria-hidden="true" />}
      title={t('challengeExpiredTitle')}
      description={t(
        expiry.restartAvailable
          ? 'challengeExpiredDescription'
          : 'authorizationRestartUnavailable',
      )}
    >
      <LoginClient client={data.client} locale={data.locale} />
      {data.error ? <ErrorAlert className="mb-5" message={data.error} /> : null}
      {expiry.restartAvailable ? (
        <ProgressiveForm
          action={action}
          className="progressive-form"
          enhancementErrorMessage={t('enhancedNavigationError')}
        >
          <input type="hidden" name="intent" value="restart" />
          <input type="hidden" name="login_id" value={data.loginId} />
          <input type="hidden" name="csrf_token" value={data.csrfToken} />
          <input type="hidden" name="ui_locales" value={data.uiLocales} />
          <SubmitButton fullWidth>{t('restartSignIn')}</SubmitButton>
        </ProgressiveForm>
      ) : signInAgain ? (
        <a href={signInAgain} className={buttonVariants({ className: 'w-full' })}>
          {data.client
            ? translate(data.locale, 'returnToApplication', { application: data.client.name })
            : t('signInAgain')}
        </a>
      ) : null}
    </AuthShell>
  )
}
