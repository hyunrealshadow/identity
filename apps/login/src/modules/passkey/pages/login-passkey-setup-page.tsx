import { Button } from '@unrealshadow/ui-kit/components/button'
import { Field, FieldLabel } from '@unrealshadow/ui-kit/components/field'
import { Input } from '@unrealshadow/ui-kit/components/input'
import { ArrowLeft, CircleAlert, Fingerprint } from 'lucide-react'
import { useEffect, useRef, useState, type FormEvent } from 'react'

import { AccountAvatar } from '@unrealshadow/ui-kit/components/account-avatar'
import { EnrollmentMethodSwitch } from '#/modules/mfa/components/enrollment-method-switch'
import { AuthShell } from '#/components/auth-shell'
import { ErrorAlert } from '#/components/form-alert'
import { ProgressiveForm } from '#/components/progressive-form'
import { SubmitButton } from '#/components/submit-button'
import type { LoginStatusResponse } from '#/lib/identity-types'
import { translate, type Locale } from '#/lib/i18n'
import { LoginClient } from '#/modules/auth/components/login-client'
import { loginPasskeySetupPath } from '#/modules/auth/lib/login-navigation'
import {
  RecoveryCodeList,
  RecoveryCodeTools,
} from '#/modules/mfa/components/recovery-code-tools'
import { PasskeyLogin } from '#/modules/passkey/components/passkey-login'
import {
  createPasskey,
  passkeysSupported,
  type PasskeyOptions,
} from '#/modules/passkey/lib/passkey'

export interface PasskeySetupPageData {
  loginId: string
  locale: Locale
  uiLocales: string
  csrfToken: string
  status?: LoginStatusResponse
  recoveryCodes: Array<string>
  optionsJson?: string
  error?: string
  restartRequired: boolean
  restartUnavailable: boolean
}

export type ConfirmPasskeyFn = (input: {
  loginId: string
  csrfToken: string
  challengeId: string
  name: string
  credential: string
  locale: Locale
}) => Promise<{ registered?: boolean; error?: string }>

export function PasskeySetupPageView({
  data,
  onConfirmPasskey,
}: {
  data: PasskeySetupPageData
  onConfirmPasskey: ConfirmPasskeyFn
}) {
  const t = (key: Parameters<typeof translate>[1]) => translate(data.locale, key)
  const options = data.optionsJson
    ? (JSON.parse(data.optionsJson) as PasskeyOptions)
    : undefined
  const user = data.status?.user
  const hasRecoveryCodes = data.recoveryCodes.length > 0
  // Recovery codes first (they are stored with the new passkey), then
  // registration, then sign-in with the passkey just created.
  const [screen, setScreen] = useState<'recovery' | 'create' | 'signIn'>(
    hasRecoveryCodes ? 'recovery' : 'create',
  )
  const [name, setName] = useState('')
  const [supported, setSupported] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const registration = useRef<AbortController | null>(null)
  const pathname = loginPasskeySetupPath
  const canSwitchAccount = !data.status?.requires_reauthentication
  // The user picked a passkey among other methods, rather than the sign-in
  // requiring one.
  const chosen = (data.status?.enrollment_methods?.length ?? 0) > 1

  useEffect(() => {
    setSupported(passkeysSupported())
    return () => registration.current?.abort()
  }, [])

  async function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!options || registration.current || !supported || !name.trim()) return
    const controller = new AbortController()
    registration.current = controller
    setBusy(true)
    setError('')
    try {
      const credential = await createPasskey(options, controller.signal)
      if (controller.signal.aborted) return
      const result = await onConfirmPasskey({
        loginId: data.loginId,
        csrfToken: data.csrfToken,
        challengeId: options.challenge_id,
        name: name.trim(),
        credential: JSON.stringify(credential),
        locale: data.locale,
      })
      if (controller.signal.aborted) return
      if (result.registered) setScreen('signIn')
      else setError(result.error ?? t('passkeyFailed'))
    } catch (caught) {
      if (!controller.signal.aborted) {
        const cancelled =
          (caught instanceof Error || caught instanceof DOMException) &&
          caught.name === 'NotAllowedError'
        setError(t(cancelled ? 'passkeyCancelled' : 'passkeyFailed'))
      }
    } finally {
      if (registration.current === controller) {
        registration.current = null
        setBusy(false)
      }
    }
  }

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
        data.restartRequired ? (
          <CircleAlert className="size-6" aria-hidden="true" />
        ) : undefined
      }
      title={
        data.restartRequired
          ? t('challengeExpiredTitle')
          : screen === 'recovery'
            ? t('accountRecoveryCodesTitle')
            : screen === 'signIn'
              ? t('passkeySetupSignInTitle')
              : t('passkeySetupTitle')
      }
      description={
        data.restartUnavailable
          ? t('authorizationRestartUnavailable')
          : data.restartRequired
            ? data.error || t('challengeExpiredDescription')
            : screen === 'recovery'
              ? t(chosen ? 'passkeySetupChosenRecoveryDescription' : 'passkeySetupRecoveryDescription')
              : screen === 'signIn'
                ? t('passkeySetupSignInDescription')
                : t(chosen ? 'passkeySetupChosenDescription' : 'passkeySetupLoginDescription')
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
        <ErrorAlert
          className="mb-5"
          title={t('verificationFailed')}
          message={data.error}
        />
      ) : null}

      {data.restartRequired && !data.restartUnavailable ? (
        <ProgressiveForm
          action={pathname}
          enhancementErrorMessage={t('enhancedNavigationError')}
        >
          <input type="hidden" name="intent" value="restart" />
          {hiddenFields}
          <SubmitButton fullWidth>{t('restartSignIn')}</SubmitButton>
        </ProgressiveForm>
      ) : null}

      {!data.restartRequired && options && screen === 'recovery' ? (
        <>
          <RecoveryCodeList
            codes={data.recoveryCodes}
            copyLabel={t('accountRecoveryCodeCopy')}
            copiedLabel={t('accountRecoveryCodeCopied')}
          />
          <div className="js-only mt-3 flex flex-wrap gap-2">
            <RecoveryCodeTools
              codes={data.recoveryCodes}
              copyLabel={t('accountRecoveryCodesCopy')}
              copiedLabel={t('accountRecoveryCodesCopied')}
              printLabel={t('accountRecoveryCodesPrint')}
              downloadLabel={t('accountRecoveryCodesDownload')}
            />
          </div>
          <Button
            className="js-only mt-6 w-full"
            onClick={() => setScreen('create')}
          >
            {t('mfaSetupRecoveryContinue')}
          </Button>
          <p className="no-js-only mt-6 text-xs text-muted-foreground">
            {t('passkeyRequiresJavascript')}
          </p>
        </>
      ) : null}

      {!data.restartRequired && options && screen === 'create' ? (
        <form
          className="space-y-6"
          onSubmit={(event) => void register(event)}
          noValidate
        >
          <Field>
            <FieldLabel htmlFor="passkey-setup-name">
              {t('passkeyName')}
            </FieldLabel>
            <Input
              id="passkey-setup-name"
              value={name}
              maxLength={100}
              autoFocus
              placeholder={t('passkeyNamePlaceholder')}
              onChange={(event) => setName(event.target.value)}
            />
          </Field>
          <Button
            type="submit"
            className="w-full"
            disabled={!supported || !name.trim()}
            loading={busy}
          >
            {busy ? null : <Fingerprint aria-hidden="true" />}
            {t('passkeySetupCreate')}
          </Button>
          <p className="no-js-only text-xs text-muted-foreground">
            {t('passkeyRequiresJavascript')}
          </p>
          {!supported ? (
            <p className="js-only text-xs text-muted-foreground">
              {t('passkeyUnsupported')}
            </p>
          ) : null}
          {error ? (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          ) : null}
        </form>
      ) : null}

      {!data.restartRequired && screen === 'signIn' ? (
        <PasskeyLogin
          loginId={data.loginId}
          csrfToken={data.csrfToken}
          locale={data.locale}
          uiLocales={data.uiLocales || undefined}
          primary
        />
      ) : null}

      {!data.restartRequired ? (
        <EnrollmentMethodSwitch
          status={data.status}
          loginId={data.loginId}
          uiLocales={data.uiLocales || undefined}
          locale={data.locale}
        />
      ) : null}

      {!data.restartRequired && canSwitchAccount && data.loginId ? (
        <ProgressiveForm
          action={pathname}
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
