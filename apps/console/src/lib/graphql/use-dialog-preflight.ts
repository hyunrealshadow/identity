import { useContext } from 'react'

import { getAuthSession } from '#/lib/auth/session'
import { useTranslator } from '#/lib/i18n'
import { toast } from '#/lib/toast'
import { RequestableAccessContext } from './access-context'
import { DialogReauthenticationContext } from './dialog-reauthentication-context'
import { evaluateConsoleAccess, preflightStepUp } from './preflight'
import type { AnyDocument } from './query-keys'

/** Check the operation before mounting a form or confirmation dialog. */
export function useDialogPreflight() {
  const requestable = useContext(RequestableAccessContext)
  const requireReauthentication = useContext(DialogReauthenticationContext)
  const t = useTranslator()

  return (operation: AnyDocument, open: () => void) => {
    const session = getAuthSession()
    if (requireReauthentication) {
      if (!session || session.expiresAt <= Date.now()) {
        void requireReauthentication(undefined, { reason: 'expiry' })
        return
      }

      // Console dialog mutations have unconditional selections. Where a
      // future operation needs form variables to choose selections, the
      // request path evaluates them again at submit.
      const decision = evaluateConsoleAccess(operation, undefined, session, requestable)
      if (decision?.status === 'reauthentication') {
        void requireReauthentication(preflightStepUp(decision), {
          reason: 'step_up',
          manual: true,
        })
        return
      }
      if (decision?.status === 'forbidden') {
        toast.error(t('forbiddenDescription'))
        return
      }
    }

    open()
  }
}
