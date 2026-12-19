import { useContext, useEffect, useState } from 'react'

import { getAuthSession } from '#/lib/auth/session'
import { useSessionVersion } from '#/lib/auth/session-version'
import { RequestableAccessContext } from './access-context'
import { evaluateConsoleAccess } from './preflight'
import type { AnyDocument } from './query-keys'

export function useOperationStepUp(document?: AnyDocument, variables?: unknown): boolean {
  useSessionVersion()
  const requestable = useContext(RequestableAccessContext)
  const [, refresh] = useState(0)
  const session = getAuthSession()
  const now = Date.now()
  let nextUpdate: number | undefined
  let stepUp = false

  if (document && session && session.expiresAt > now) {
    const decision = evaluateConsoleAccess(document, variables, session, requestable)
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
          document, variables, session, requestable, undefined,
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
