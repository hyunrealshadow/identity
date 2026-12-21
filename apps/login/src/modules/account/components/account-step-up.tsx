import { createStepUp, type StepUpAdapter, type StepUpResume } from '@identity/hooks'
import { useLocation, useNavigate } from '@tanstack/react-router'
import { useCallback } from 'react'

import { accountResumeKey } from '#/modules/account/lib/account-reauth'

/**
 * Account dialogs that need fresh authentication open through these hooks.
 * An operation is the account action that prepares the dialog: a `prepare-*`
 * check or a preparation such as `begin-totp`.
 */
export const {
  StepUpProvider: AccountStepUpProvider,
  useStepUp: useAccountStepUp,
  useStepUpGate: useAccountStepUpGate,
  useStepUpRequired: useAccountStepUpRequired,
} = createStepUp<string>()

export type AccountStepUpAdapter = StepUpAdapter<string>

/** Reauthentication returns with `?resume=<key>`; the gate consumes it once. */
export function useAccountResume(key: string | undefined): StepUpResume {
  const navigate = useNavigate()
  const location = useLocation()
  const pathname = location.pathname
  const resume = (location.search as Record<string, unknown>).resume
  const acknowledge = useCallback(() => {
    void navigate({ to: pathname, replace: true })
  }, [navigate, pathname])
  return { requested: key !== undefined && resume === key, acknowledge }
}

export { accountResumeKey }
