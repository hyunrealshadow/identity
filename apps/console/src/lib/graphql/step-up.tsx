import {
  createStepUp,
  noStepUpResume,
  type StepUpAdapter,
  type StepUpOutcome,
} from '@identity/hooks'
import { useContext, useMemo, useRef, type ReactNode } from 'react'

import { ReauthenticationControlContext } from '#/lib/auth/reauthentication-control'
import { getAuthSession } from '#/lib/auth/session'
import { useTranslator } from '#/lib/i18n'
import { flash } from '#/lib/flash'
import { RequestableAccessContext } from './access-context'
import { evaluateConsoleAccess, preflightStepUp, type RequestableAccess } from './preflight'
import type { AnyDocument } from './query-keys'

/** Outside an authenticated workspace nothing is checked locally; the server still is. */
const unchecked: StepUpAdapter<AnyDocument> = {
  ensure: async () => ({ status: 'ready' }),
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
        flash.error(t('forbiddenDescription'))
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
      // Console triggers have no inline error slot, so a failure is a page notification.
      async ensure(operation) {
        try {
          return await ensure(operation)
        } catch {
          flash.error(t('authPopupFailedTitle'))
          return { status: 'stopped' }
        }
      },
      useResume: () => noStepUpResume,
      failureMessage: () => t('authPopupFailedTitle'),
    }
  }, [control, t])

  if (!adapter) return <>{children}</>
  return <StepUpProvider adapter={adapter}>{children}</StepUpProvider>
}
