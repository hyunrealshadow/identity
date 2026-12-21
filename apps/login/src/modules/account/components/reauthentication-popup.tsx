import { Alert, AlertDescription } from '@unrealshadow/ui-kit/components/alert'
import { Button } from '@unrealshadow/ui-kit/components/button'
import { Dialog, DialogContent, DialogTitle } from '@unrealshadow/ui-kit/components/dialog'
import { useQueryClient } from '@tanstack/react-query'
import { CircleAlert, TriangleAlert } from 'lucide-react'
import { useRouter } from '@tanstack/react-router'
import { useServerFn } from '@tanstack/react-start'
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import type { AccountActionInput, AccountActionResult } from '#/modules/account/lib/account-action.server'
import { preflightAccountAction, type AccountAccessContext } from '#/modules/account/lib/account-operations'
import { runAccountAction } from '#/modules/account/lib/account-actions'
import { ACCOUNT_QUERY_KEY } from '#/modules/account/lib/account-query'
import { accountResumeKey } from '#/modules/account/lib/account-reauth'
import {
  AccountStepUpProvider,
  useAccountResume,
  type AccountStepUpAdapter,
} from '#/modules/account/components/account-step-up'
import { openAccountReauthPopup, safeAccountReauthReturnTo, verifyAccountReauthMessage, type AccountReauthRequest } from '#/lib/popup-reauth'
import { translate, type Locale } from '#/lib/i18n'

interface AccountReauthContextValue {
  requestReauth: (request: AccountReauthRequest) => void
  prepareAction: (action: string) => Promise<AccountActionResult & { localError?: string }>
  executeAction: (input: AccountActionInput) => Promise<AccountActionResult & { localError?: string }>
}
const AccountReauthContext = createContext<AccountReauthContextValue | null>(null)
export function useAccountReauth(): AccountReauthContextValue {
  const context = useContext(AccountReauthContext)
  const execute = useServerFn(runAccountAction)
  const fallback = useMemo<AccountReauthContextValue>(() => ({
    requestReauth: (request: AccountReauthRequest) => { window.location.assign(request.url) },
    prepareAction: async () => ({ ok: true }),
    executeAction: (input: AccountActionInput) => execute({ data: input }),
  }), [execute])
  return context ?? fallback
}

/** Owns one browser window; no authentication page is nested in the account UI. */
export function AccountReauthProvider({ locale, access, children }: { locale: Locale; access?: AccountAccessContext; children: ReactNode }) {
  const router = useRouter()
  const queryClient = useQueryClient()
  const execute = useServerFn(runAccountAction)
  const popup = useRef<Window | null>(null)
  const pending = useRef<AccountReauthRequest | undefined>(undefined)
  const handled = useRef(false)
  const retrying = useRef(false)
  const [request, setRequest] = useState<AccountReauthRequest>()
  const [notice, setNotice] = useState<'blocked' | 'error'>()
  const [isRetrying, setIsRetrying] = useState(false)
  const t = (key: Parameters<typeof translate>[1]) => translate(locale, key)

  const cancel = useCallback(() => {
    handled.current = true
    pending.current = undefined
    popup.current?.close()
    popup.current = null
    setRequest(undefined)
    setNotice(undefined)
  }, [])
  const requestReauth = useCallback((next: AccountReauthRequest) => {
    // State is installed before navigating so even an immediate callback is bound.
    pending.current = next
    handled.current = false
    setRequest(next)
    const child = popup.current && !popup.current.closed ? popup.current : openAccountReauthPopup()
    popup.current = child
    if (!child) { setNotice('blocked'); return }
    setNotice(undefined)
    child.location.replace(next.url)
    child.focus()
  }, [])

  const prepareAction = useCallback(async (action: string): Promise<AccountActionResult & { localError?: string }> => {
    const decision = preflightAccountAction(action, access)
    // A local `forbidden` cannot prove the live server condition: the elevated
    // token may have been minted for another purpose, in which case the server
    // can still recover by starting a step-up for this one. Only the server
    // decides that, so a denial is not surfaced here.
    if (decision.status === 'reauthentication') {
      // The server resolves the challenge without receiving pending credentials.
      const result = await execute({ data: { action, values: {}, preflightOnly: true } })
      if (result.redirect) cancel()
      return result
    }
    return { ok: true }
  }, [access, cancel, execute])
  const executeAction = useCallback(async (input: AccountActionInput) => {
    const prepared = await prepareAction(input.action)
    if (prepared.reauth || prepared.localError || !prepared.ok) return prepared
    // A stronger current server session may satisfy an older page snapshot.
    // No MFA occurred in this branch; this is still the original explicit action.
    const result = await execute({ data: input })
    if (result.redirect) cancel()
    return result
  }, [cancel, execute, prepareAction])

  useEffect(() => {
    function onMessage(event: MessageEvent) {
      const current = pending.current
      if (!current || handled.current) return
      const message = verifyAccountReauthMessage({
        data: event.data, origin: event.origin, expectedOrigin: window.location.origin,
        source: event.source, expectedSource: popup.current, expectedState: current.state,
      })
      if (!message) return
      handled.current = true
      popup.current?.close()
      popup.current = null
      if (message.result === 'cancelled') { cancel(); return }
      if (message.result !== 'success') { setNotice('error'); return }
      const returnTo = safeAccountReauthReturnTo(message.returnTo) ?? '/account/security'
      pending.current = undefined
      setRequest(undefined)
      setNotice(undefined)
      void (async () => {
        await queryClient.invalidateQueries({ queryKey: ACCOUNT_QUERY_KEY })
        await router.invalidate()
        // Resume the editor, never replay the mutation that requested verification.
        await router.navigate({ href: returnTo })
      })()
    }
    window.addEventListener('message', onMessage)
    return () => window.removeEventListener('message', onMessage)
  }, [cancel, queryClient, router])
  useEffect(() => {
    if (!request) return
    const timer = window.setInterval(() => {
      if (pending.current !== request || !popup.current?.closed) return
      // An explicit close is a cancellation, not an automatic retry.
      cancel()
    }, 300)
    return () => window.clearInterval(timer)
  }, [cancel, request])
  useEffect(() => () => { popup.current?.close() }, [])

  const retry = useCallback(async () => {
    const current = pending.current
    if (!current || retrying.current) return
    retrying.current = true
    setIsRetrying(true)
    try {
      const result = await execute({ data: { action: 'retry-reauthentication', values: { state: current.state } } })
      if (pending.current !== current) return
      if (result.redirect) { cancel(); window.location.assign(result.redirect) }
      else if (result.reauth) requestReauth(result.reauth)
      else { popup.current?.close(); popup.current = null; setNotice('error') }
    } catch {
      if (pending.current === current) { popup.current?.close(); popup.current = null; setNotice('error') }
    } finally {
      retrying.current = false
      setIsRetrying(false)
    }
  }, [cancel, execute, requestReauth])

  const value = useMemo(() => ({ requestReauth, executeAction, prepareAction }), [requestReauth, executeAction, prepareAction])
  const stepUp = useMemo<AccountStepUpAdapter>(() => ({
    async ensure(action) {
      // The server checks live access, or runs a preparation that renders
      // the dialog, and answers with a reauthentication when it must.
      const result: AccountActionResult & { localError?: string } =
        await executeAction({ action, values: {} })
      if (result.localError) return { status: 'failed', message: result.localError }
      if (result.reauth) {
        requestReauth(result.reauth)
        return { status: 'pending' }
      }
      if (result.redirect) {
        window.location.assign(result.redirect)
        return { status: 'stopped' }
      }
      // A preparation may have stored what the dialog shows, and a refusal
      // leaves its message in the flash only the loader reads.
      await queryClient.invalidateQueries({ queryKey: ACCOUNT_QUERY_KEY })
      await router.invalidate()
      return result.ok ? { status: 'ready' } : { status: 'stopped' }
    },
    useRequired: (action) =>
      action !== undefined && preflightAccountAction(action, access).status === 'reauthentication',
    resumeKey: accountResumeKey,
    useResume: useAccountResume,
    failureMessage: () => translate(locale, 'accountRequestFailed'),
  }), [access, executeAction, locale, queryClient, requestReauth, router])
  const noticeMessage = notice === 'blocked' ? t('accountReauthPopupBlocked') : t('accountReauthFailed')
  return <AccountReauthContext.Provider value={value}>
    <AccountStepUpProvider adapter={stepUp}>{children}</AccountStepUpProvider>
    <Dialog open={Boolean(notice && request)} onOpenChange={(open) => { if (!open) cancel() }}>
      {notice && request ? (
        <DialogContent showCloseButton={false} className="sm:max-w-md">
          <Alert variant={notice === 'blocked' ? 'default' : 'destructive'}>
            {notice === 'blocked' ? <TriangleAlert className="text-warning" aria-hidden="true" /> : <CircleAlert aria-hidden="true" />}
            <AlertDescription>
              <DialogTitle className="text-sm font-medium text-current">{noticeMessage}</DialogTitle>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button size="sm" loading={isRetrying} onClick={() => void retry()}>{t('accountReauthPopupContinue')}</Button>
                <Button size="sm" variant="ghost" onClick={() => window.location.assign(request.url)}>{t('accountReauthOpenWindow')}</Button>
                <Button size="sm" variant="ghost" onClick={cancel}>{t('close')}</Button>
              </div>
            </AlertDescription>
          </Alert>
        </DialogContent>
      ) : null}
    </Dialog>
  </AccountReauthContext.Provider>
}
