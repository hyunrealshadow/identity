import { AccountAvatar } from '@unrealshadow/ui-kit/components/account-avatar'
import { Badge } from '@unrealshadow/ui-kit/components/badge'
import { ArrowLeft, ChevronRight, CircleAlert, Fingerprint, Smartphone } from 'lucide-react'

import { AuthShell } from '#/components/auth-shell'
import { ErrorAlert } from '#/components/form-alert'
import { ProgressiveForm } from '#/components/progressive-form'
import { SubmitButton } from '#/components/submit-button'
import type { EnrollmentMethod, LoginStatusResponse } from '#/lib/identity-types'
import { translate, type Locale } from '#/lib/i18n'
import { LoginClient } from '#/modules/auth/components/login-client'
import {
  loginMfaMethodPath,
  loginMfaSetupDestination,
  loginPasskeySetupDestination,
} from '#/modules/auth/lib/login-navigation'

export interface MfaMethodPageData {
  loginId: string
  locale: Locale
  uiLocales: string
  csrfToken: string
  status?: LoginStatusResponse
  methods: Array<EnrollmentMethod>
  error?: string
  restartRequired: boolean
  restartUnavailable: boolean
}

const options = {
  passkey: {
    icon: Fingerprint,
    title: 'mfaMethodPasskey',
    description: 'mfaMethodPasskeyDescription',
  },
  otp: {
    icon: Smartphone,
    title: 'mfaMethodAuthenticator',
    description: 'mfaMethodAuthenticatorDescription',
  },
} as const

/**
 * The choice of second factor for a sign-in that requires one. Each option is
 * a plain link to its setup page, so the choice works without JavaScript; the
 * first option is the one the server recommends.
 */
export function MfaMethodPageView({ data }: { data: MfaMethodPageData }) {
  const t = (key: Parameters<typeof translate>[1]) => translate(data.locale, key)
  const user = data.status?.user
  const uiLocales = data.uiLocales || undefined
  const canSwitchAccount = !data.status?.requires_reauthentication
  const hiddenFields = (
    <>
      <input type="hidden" name="login_id" value={data.loginId} />
      <input type="hidden" name="csrf_token" value={data.csrfToken} />
      <input type="hidden" name="ui_locales" value={data.uiLocales} />
    </>
  )

  return (
    <AuthShell
      lang={data.locale}
      locale={data.locale}
      showPreferences
      tone={data.restartRequired ? 'danger' : 'default'}
      titleIcon={
        data.restartRequired ? <CircleAlert className="size-6" aria-hidden="true" /> : undefined
      }
      title={data.restartRequired ? t('challengeExpiredTitle') : t('mfaMethodTitle')}
      description={
        data.restartUnavailable
          ? t('authorizationRestartUnavailable')
          : data.restartRequired
            ? data.error || t('challengeExpiredDescription')
            : t('mfaMethodDescription')
      }
    >
      <LoginClient client={data.status?.client} locale={data.locale} />
      {user ? (
        <div className="mb-6 flex items-center gap-3 rounded-xl border bg-muted/50 p-3">
          <AccountAvatar name={user.name} picture={user.picture} />
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-semibold">{user.name}</p>
            <p className="truncate text-xs text-muted-foreground">{user.email}</p>
          </div>
        </div>
      ) : null}

      {data.error && !data.restartRequired ? (
        <ErrorAlert className="mb-5" title={t('verificationFailed')} message={data.error} />
      ) : null}

      {data.restartRequired && !data.restartUnavailable ? (
        <ProgressiveForm
          action={loginMfaMethodPath}
          enhancementErrorMessage={t('enhancedNavigationError')}
        >
          <input type="hidden" name="intent" value="restart" />
          {hiddenFields}
          <SubmitButton fullWidth>{t('restartSignIn')}</SubmitButton>
        </ProgressiveForm>
      ) : null}

      {!data.restartRequired ? (
        <ul className="grid gap-3">
          {data.methods.map((method, index) => {
            const option = options[method]
            const Icon = option.icon
            const href =
              method === 'passkey'
                ? loginPasskeySetupDestination(data.loginId, uiLocales)
                : loginMfaSetupDestination(data.loginId, uiLocales)
            return (
              <li key={method}>
                <a
                  href={href}
                  className="flex items-center gap-4 rounded-xl border p-4 transition-colors hover:bg-muted/60 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
                >
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-muted text-foreground">
                    <Icon className="size-5" aria-hidden="true" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                      {t(option.title)}
                      {index === 0 && method === 'passkey' ? (
                        // Without JavaScript a passkey cannot be created, so
                        // it is not recommended there.
                        <Badge variant="secondary" className="js-only">
                          {t('mfaMethodRecommended')}
                        </Badge>
                      ) : null}
                    </span>
                    <span className="mt-1 block text-xs leading-5 text-muted-foreground">
                      {t(option.description)}
                    </span>
                    {method === 'passkey' ? (
                      <span className="no-js-only mt-1 block text-xs leading-5 text-destructive">
                        {t('passkeyRequiresJavascript')}
                      </span>
                    ) : null}
                  </span>
                  <ChevronRight className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                </a>
              </li>
            )
          })}
        </ul>
      ) : null}

      {!data.restartRequired && canSwitchAccount && data.loginId ? (
        <ProgressiveForm
          action={loginMfaMethodPath}
          className="mt-6"
          enhancementErrorMessage={t('enhancedNavigationError')}
        >
          {hiddenFields}
          <SubmitButton
            name="intent"
            value="switch"
            variant="link"
            size="sm"
            className="mx-auto flex w-fit font-semibold"
          >
            <ArrowLeft className="size-4" aria-hidden="true" />
            {t('switchAccount')}
          </SubmitButton>
        </ProgressiveForm>
      ) : null}
    </AuthShell>
  )
}
