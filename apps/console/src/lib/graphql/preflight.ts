import { preflightOperation, type PreflightResult } from '@identity/graphql-access'

import type { AuthSession } from '#/lib/auth/session'
import type { AnyDocument } from './query-keys'
import { graphqlDocumentText, type GraphQLStepUp } from './transport'

export interface RequestableAccess {
  session: AuthSession
  scopes: readonly string[]
}

/** Evaluate the same generated operation for presentation and dispatch. */
export function evaluateConsoleAccess(
  document: AnyDocument,
  variables: unknown,
  session: AuthSession,
  requestable: RequestableAccess | null,
  operationName?: string,
  now = Math.floor(Date.now() / 1_000),
): PreflightResult | undefined {
  try {
    const text = graphqlDocumentText(document)
    const input = variables as Record<string, unknown> | undefined
    const context = {
      scopes: session.grantedScopes,
      acr: session.claims.acr,
      authTime: session.claims.auth_time,
      user: true,
      now,
    }
    const decision = preflightOperation(text, input, context, operationName)
    // Only the current session's live eligibility can turn a clipped write
    // scope into an authentication challenge. It never supplies a token grant.
    if (
      decision.status === 'forbidden' &&
      decision.requiredScopes.length > 0 &&
      requestable?.session === session &&
      decision.requiredScopes.every(
        (scope) => context.scopes.includes(scope) || requestable.scopes.includes(scope),
      )
    ) {
      const eligible = preflightOperation(
        text, input, { ...context, scopes: [...context.scopes, ...requestable.scopes] },
        operationName,
      )
      if (eligible.status === 'reauthentication') return eligible
    }
    return decision
  } catch {
    // The server decides when a document cannot be evaluated locally.
    return undefined
  }
}

export function preflightStepUp(result: PreflightResult): GraphQLStepUp {
  const stepUp: GraphQLStepUp = { source: 'preflight', recoveryManaged: true }
  if (result.acrValues) stepUp.acrValues = result.acrValues
  if (result.maxAge !== undefined) stepUp.maxAge = result.maxAge
  if (result.requiredScopes.length > 0)
    stepUp.requiredScopes = result.requiredScopes
  return stepUp
}
