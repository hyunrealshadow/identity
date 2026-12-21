import {
  createStepUp,
  noStepUpResume,
  type StepUpAdapter,
  type StepUpOutcome,
} from '@identity/hooks'
import { useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'

import { ReauthenticationControlContext } from '#/lib/auth/reauthentication-control'
import { getAuthSession } from '#/lib/auth/session'
import { useSessionVersion } from '#/lib/auth/session-version'
import { useTranslator } from '#/lib/i18n'
import { toast } from '#/lib/toast'
import { RequestableAccessContext } from './access-context'
import { evaluateConsoleAccess, preflightStepUp, type RequestableAccess } from './preflight'
import type { AnyDocument } from './query-keys'

/**
 * Whether the operation needs reauthentication now. It re-renders when the
 * session, or the freshness the operation relies on, expires.
 */
function useOperationRequiresStepUp(document?: AnyDocument): boolean {
  useSessionVersion()
  const requestable = useContext(RequestableAccessContext)
  const [, refresh] = useState(0)
  const session = getAuthSession()
  const now = Date.now()
  let nextUpdate: number | undefined
  let stepUp = false

  if (document && session && session.expiresAt > now) {
    const decision = evaluateConsoleAccess(document, undefined, session, requestable)
    stepUp = decision?.status === 'reauthentication'
    nextUpdate = session.expiresAt

    const authTime = session.claims.auth_time
    if (authTime !== undefined && Number.isFinite(authTime)) {
      if (authTime * 1_000 > now) {
        nextUpdate = Math.min(nextUpdate, authTime * 1_000)
      } else if (!stepUp && decision?.status !== 'unknown') {
        // Use the evaluator to discover the operation's freshness boundary,
        // including stricter requirements on protected nested selections.
        const stale = evaluateConsoleAccess(
          document, undefined, session, requestable, undefined,
          Math.ceil(session.expiresAt / 1_000),
        )
        if (stale?.status === 'reauthentication' && stale.maxAge !== undefined) {
          const expires = (Math.floor(authTime + stale.maxAge) + 1) * 1_000
          if (expires > now) nextUpdate = Math.min(nextUpdate, expires)
        }
      }
    }
  }

  useEffect(() => {
    if (nextUpdate === undefined) return
    const timer = window.setTimeout(
      () => refresh((current) => current + 1),
      Math.max(0, Math.min(nextUpdate - Date.now(), 2_147_483_647)),
    )
    return () => window.clearTimeout(timer)
  }, [nextUpdate])

  return stepUp
}

/** Outside an authenticated workspace nothing is checked locally; the server still is. */
const unchecked: StepUpAdapter<AnyDocument> = {
  ensure: async () => ({ status: 'ready' }),
  useRequired: useOperationRequiresStepUp,
  useResume: () => noStepUpResume,
  failureMessage: () => '',
}

/**
 * Console dialogs that need fresh authentication open through these hooks.
 * An operation is the generated document the dialog submits; its selections
 * are unconditional, and the request path evaluates variables again at submit.
 */
export const {
  StepUpProvider,
  useStepUp: useConsoleStepUp,
  useStepUpGate: useConsoleStepUpGate,
  useStepUpRequired: useConsoleStepUpRequired,
} = createStepUp<AnyDocument>(unchecked)

/** Checks operations against the workspace session before their dialogs open. */
export function ConsoleStepUpProvider({ children }: { children: ReactNode }) {
  const control = useContext(ReauthenticationControlContext)
  const requestable = useContext(RequestableAccessContext)
  const t = useTranslator()
  const requestableRef = useRef<RequestableAccess | null>(requestable)
  requestableRef.current = requestable

  const adapter = useMemo<StepUpAdapter<AnyDocument> | null>(() => {
    if (!control) return null
    const { requireReauthentication, waitForReauthentication } = control

    async function ensure(operation: AnyDocument): Promise<StepUpOutcome> {
      const session = getAuthSession()
      if (!session || session.expiresAt <= Date.now()) {
        void requireReauthentication(undefined, { reason: 'expiry' })
        return { status: 'stopped' }
      }
      const decision = evaluateConsoleAccess(operation, undefined, session, requestableRef.current)
      if (decision?.status === 'forbidden') {
        toast.error(t('forbiddenDescription'))
        return { status: 'stopped' }
      }
      if (decision?.status !== 'reauthentication') return { status: 'ready' }

      await requireReauthentication(preflightStepUp(decision), {
        reason: 'step_up',
        manual: true,
      })
      await waitForReauthentication()
      // Only a validated popup replaces the session; a cancelled or failed
      // attempt leaves the old one, and the dialog stays closed.
      const next = getAuthSession()
      if (!next || next === session) return { status: 'stopped' }
      // The new token's live eligibility loads after this; the server
      // still enforces the operation when the dialog submits.
      const after = evaluateConsoleAccess(operation, undefined, next, null)
      return after?.status === 'reauthentication' ? { status: 'stopped' } : { status: 'ready' }
    }

    return {
      // Console triggers have no inline error slot, so a failure is a toast.
      async ensure(operation) {
        try {
          return await ensure(operation)
        } catch {
          toast.error(t('authPopupFailedTitle'))
          return { status: 'stopped' }
        }
      },
      useRequired: useOperationRequiresStepUp,
      useResume: () => noStepUpResume,
      failureMessage: () => t('authPopupFailedTitle'),
    }
  }, [control, t])

  if (!adapter) return <>{children}</>
  return <StepUpProvider adapter={adapter}>{children}</StepUpProvider>
}
