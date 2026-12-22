import {
  type AccountToken,
  accessToken,
  clearAuthorizationCookie,
  elevatedAccessToken,
} from './oauth.server'
import { forwardRequestContext } from './request-context.server'
import { backchannelIdentityGraphqlUrl } from './identity-url.server'
import { emitEvent, fetchWithSpan } from './observability.server'
import { preflightOperation, type PreflightContext, type PreflightResult } from '@identity/graphql-access'
import { translate } from './i18n'
import { requestLocale } from './i18n.server'

/** What the caller can do to be allowed (RFC 9470 / RFC 6750 error codes). */
export type GraphqlChallenge =
  | { error: 'insufficient_user_authentication'; acrValues?: string; maxAge?: number }
  | { error: 'insufficient_scope'; scopes: string[] }

export interface GraphqlError {
  message: string
  extensions?: {
    kind?: string
    /** Catalog code; absent only on errors raised locally by preflight. */
    code?: number
    challenge?: GraphqlChallenge
    fields?: Array<{ field: string; code: number; message: string }>
  }
}

export class GraphqlRequestError extends Error {
  readonly errors: Array<GraphqlError>
  readonly challenge?: StepUpChallenge

  constructor(errors: Array<GraphqlError>, challenge?: StepUpChallenge) {
    super(errors[0]?.message ?? 'GraphQL request failed')
    this.name = 'GraphqlRequestError'
    this.errors = errors
    this.challenge = challenge
  }
}

/** No usable account credential remains; recovery must use ordinary sign-in. */
export class AccountSessionExpiredError extends Error {
  constructor() {
    super(translate(requestLocale(), 'accountAuthenticationRequired'))
    this.name = 'AccountSessionExpiredError'
  }
}

export interface StepUpChallenge {
  acrValues?: string
  maxAge?: number
}

interface GraphqlOptions { authorization?: 'default' | 'elevated' }

async function graphqlAccessToken(options?: GraphqlOptions) {
  return options?.authorization === 'elevated'
    ? ((await elevatedAccessToken()) ?? (await accessToken()))
    : await accessToken()
}

/**
 * The token to use for an operation, with the local check's verdict on it.
 *
 * An elevation serves any number of operations until it is no longer fresh
 * enough, but it is scoped for the purpose it was obtained for. When it does
 * not cover this operation, the ordinary token may, and otherwise still tells
 * whether reauthenticating would help.
 */
async function authorizeOperation(
  query: string,
  variables: Record<string, unknown> | undefined,
  options: GraphqlOptions | undefined,
) {
  const token = await graphqlAccessToken(options)
  if (!token) return
  const result = await evaluatePreflight(query, variables, token)
  if (options?.authorization !== 'elevated' || !rejects(result)) return { token, result }
  const standard = await accessToken()
  if (!standard || standard.token === token.token) return { token, result }
  const fallback = await evaluatePreflight(query, variables, standard)
  return fallback.status === 'forbidden'
    ? { token, result }
    : { token: standard, result: fallback }
}

/** Check the selected API before opening a form, without submitting it. */
export async function preflightIdentityGraphql(
  query: string,
  variables?: Record<string, unknown>,
  options?: GraphqlOptions,
) {
  const authorized = await authorizeOperation(query, variables, options)
  if (!authorized) throw new AccountSessionExpiredError()
  assertPreflightRejection(authorized.result)
}

export async function identityGraphql<T>(
  query: string,
  variables?: Record<string, unknown>,
  options?: GraphqlOptions,
) {
  const authorized = await authorizeOperation(query, variables, options)
  if (!authorized) return
  const { token, result } = authorized
  assertPreflightRejection(result)
  const headers = forwardRequestContext(
    new Headers({
      accept: 'application/graphql-response+json, application/json',
      authorization: `Bearer ${token.token}`,
      'content-type': 'application/json',
    }),
  )
  const response = await fetchWithSpan(
    new URL('/graphql', backchannelIdentityGraphqlUrl()),
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ query, variables }),
    },
  )
  let payload: { data?: T; errors?: Array<GraphqlError> } = {}
  try {
    const parsed = await response.json()
    if (parsed && typeof parsed === 'object') {
      payload = parsed as { data?: T; errors?: Array<GraphqlError> }
    }
  } catch {
    payload = {}
  }
  const locale = requestLocale()
  if (response.status === 401) {
    const challenge =
      parseStepUpChallenge(response.headers.get('www-authenticate')) ??
      extractStepUpChallenge(payload.errors)
    if (challenge) {
      throw new GraphqlRequestError(
        payload.errors?.length
          ? payload.errors
          : [{ message: translate(locale, 'accountAuthenticationRequired') }],
        challenge,
      )
    }
    await clearAuthorizationCookie()
    return
  }
  if (!response.ok || payload.errors?.length) {
    const challenge = extractStepUpChallenge(payload.errors)
    throw new GraphqlRequestError(
      payload.errors?.length
        ? payload.errors
        : [{ message: translate(locale, 'temporaryError') }],
      challenge,
    )
  }
  return payload.data
}

function extractStepUpChallenge(
  errors?: Array<GraphqlError>,
): StepUpChallenge | undefined {
  for (const error of errors ?? []) {
    const challenge = error.extensions?.challenge
    if (challenge?.error === 'insufficient_user_authentication') {
      return {
        acrValues: challenge.acrValues,
        maxAge: challenge.maxAge,
      }
    }
  }
  return undefined
}

function tokenPreflightContext({ claims }: AccountToken): PreflightContext {
  return {
    scopes: claims.scope.split(/\s+/).filter(Boolean),
    acr: claims.acr,
    authTime: claims.auth_time,
    user: true,
  }
}

/** Serialize only the context used by the same server preflight. */
export async function accountAccessContext(mfaEnabled?: boolean) {
  const standard = await graphqlAccessToken()
  const elevated = await graphqlAccessToken({ authorization: 'elevated' })
  const context = (token?: AccountToken) =>
    token ? { ...tokenPreflightContext(token), mfaEnabled } : undefined
  return { default: context(standard), elevated: context(elevated) }
}

/** Local checks never replace live authorization or submit the pending write. */
async function evaluatePreflight(
  query: string,
  variables: Record<string, unknown> | undefined,
  token: AccountToken,
): Promise<PreflightResult> {
  const context = tokenPreflightContext(token)
  let result = preflightOperation(query, variables, context)
  if (result.status === 'unknown' && context.scopes.includes('self.read')) {
    const withoutMfa = preflightOperation(query, variables, { ...context, mfaEnabled: false })
    const withMfa = preflightOperation(query, variables, { ...context, mfaEnabled: true })
    if (JSON.stringify(withoutMfa) !== JSON.stringify(withMfa)) {
      // Resolve the account-dependent requirement with a read-only query and
      // the same authorization that will be used for the pending operation.
      const headers = forwardRequestContext(new Headers({
        accept: 'application/graphql-response+json, application/json',
        authorization: `Bearer ${token.token}`,
        'content-type': 'application/json',
      }))
      try {
        const response = await fetchWithSpan(new URL('/graphql', backchannelIdentityGraphqlUrl()), {
          method: 'POST', headers,
          body: JSON.stringify({ query: 'query AccessPreflightFactors { security { mfaEnabled } }' }),
        })
        const payload = await response.json() as { data?: { security?: { mfaEnabled?: boolean } } }
        if (response.ok && typeof payload?.data?.security?.mfaEnabled === 'boolean') {
          result = preflightOperation(query, variables, { ...context, mfaEnabled: payload.data.security.mfaEnabled })
        }
      } catch {
        // Unavailable advisory state leaves the authoritative API check intact.
        emitEvent('graphql.access_preflight', { outcome: 'unresolved', reason: 'factor_context_unavailable' })
      }
    }
  }
  return result
}

function rejects(result: PreflightResult) {
  return result.status === 'forbidden' || result.status === 'reauthentication'
}

function assertPreflightRejection(result: PreflightResult) {
  if (!rejects(result)) return
  const authentication = result.status === 'reauthentication'
  emitEvent('graphql.access_preflight', {
    outcome: 'rejected', reason: result.status,
    attributes: { 'graphql.preflight': true },
  })
  const message = translate(requestLocale(), authentication ? 'accountAuthenticationRequired' : 'accountPermissionRequired')
  const challenge = authentication ? { acrValues: result.acrValues, maxAge: result.maxAge } : undefined
  throw new GraphqlRequestError([{
    message,
    extensions: {
      kind: authentication ? 'unauthorized' : 'forbidden',
      challenge: authentication
        ? { error: 'insufficient_user_authentication', acrValues: result.acrValues, maxAge: result.maxAge }
        : { error: 'insufficient_scope', scopes: result.requiredScopes },
    },
  }], challenge)
}

export function parseStepUpChallenge(
  value: string | null,
): StepUpChallenge | undefined {
  if (!value || !/^Bearer\s+/i.test(value)) return
  const error = headerParameter(value, 'error')
  if (error !== 'insufficient_user_authentication') return
  const maxAgeValue = headerParameter(value, 'max_age')
  const maxAge = maxAgeValue === undefined ? undefined : Number(maxAgeValue)
  return {
    acrValues: headerParameter(value, 'acr_values'),
    maxAge:
      maxAge !== undefined && Number.isInteger(maxAge) && maxAge >= 0
        ? maxAge
        : undefined,
  }
}

function headerParameter(value: string, name: string) {
  const quoted = value.match(new RegExp(`(?:^|[,\\s])${name}="((?:[^"\\\\]|\\\\.)*)"`, 'i'))
  if (quoted?.[1] !== undefined) {
    return quoted[1].replace(/\\(.)/g, '$1')
  }
  const unquoted = value.match(new RegExp(`(?:^|[,\\s])${name}=([^,\\s"]+)`, 'i'))
  return unquoted?.[1]
}
