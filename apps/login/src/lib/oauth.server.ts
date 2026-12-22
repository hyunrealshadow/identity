import { AuthenticationContextClass } from '@identity/graphql-access'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

import { translate } from './i18n'
import { requestLocale } from './i18n.server'
import { forwardRequestContext } from './request-context.server'
import { PASSWORD_CHANGE_CONTINUATION } from '#/modules/account/lib/account-reauth'
import {
  ACCOUNT_REAUTH_MESSAGE_TYPE,
  type AccountReauthMessage,
  type AccountReauthRequest,
  type AccountReauthResult,
} from './popup-reauth'
import {
  type GrantClaims,
  type OAuthFlowSession,
  type OAuthTokenSession,
  openOAuthFlowSession,
  useAccountHintSession,
  useAuthorizationSession,
  useAccountFlashSession,
  useOAuthFlowSession,
  useMfaEnrollmentSession,
  useMfaUiSession,
  storeAccountFlash,
} from './oauth-session.server'
import { SessionCookieTooLargeError } from './session-cookie.server'
import { emitEvent, fetchWithSpan, withSpan } from './observability.server'
import { loadApplicationUrl, loadOAuthClient } from './runtime-config.server'
import {
  backchannelIdentityApiUrl,
  publicIdentityApiUrl,
} from './identity-url.server'

const API_RESOURCE = 'urn:identity:graphql'
// No `offline_access`: the account center only acts while its user is present,
// and the provider session renews an expired token. A single-use refresh token
// could not be shared by concurrent requests and Login replicas.
const SCOPES =
  'openid profile email self.*'
const REAUTHENTICATION_SCOPES = {
  password: 'openid self.password.change',
  account: 'openid self.read self.write',
  mfa: 'openid self.read self.write',
} as const

interface TokenResponse {
  access_token: string
  id_token?: string
  scope?: string
  expires_in: number
}

/** An access token with the claims of the grant it was issued for. */
export interface AccountToken {
  token: string
  claims: GrantClaims
}

interface TokenErrorResponse {
  error?: string
  error_description?: string
}

interface ReauthenticationRequirements {
  loginHint: string
  acrValues?: string
  maxAge?: number
}

/**
 * The account-switch flag is stored alongside the ordinary sign-in flow. It is
 * an extension of the existing flow shape so the cookie format stays the same
 * apart from one additive, non-secret boolean.
 */
type SelectAccountFlow = OAuthFlowSession & { select_account?: boolean }

const pendingTokenExchanges = new Map<string, Promise<TokenResponse>>()

export class OAuthTokenExchangeError extends Error {
  readonly grantType: string
  readonly oauthError?: string
  readonly status: number

  constructor(
    grantType: string,
    status: number,
    oauthError?: string,
    description?: string,
  ) {
    const detail = [oauthError, description].filter(Boolean).join(': ')
    super(
      detail
        ? `OAuth ${grantType} exchange failed: ${detail}`
        : `OAuth ${grantType} exchange failed (${status})`,
    )
    this.name = 'OAuthTokenExchangeError'
    this.grantType = grantType
    this.oauthError = oauthError
    this.status = status
  }
}

export async function startSignIn(
  returnTo?: string,
  options?: { selectAccount?: boolean; renewAccount?: boolean },
) {
  const selectAccount = options?.selectAccount === true
  return startAuthorizationFlow('signin', safeReturnTo(returnTo, '/'), {
    selectAccount,
    // A browser with several remembered accounts continues as the one whose
    // token expired instead of asking on every renewal.
    loginHint:
      options?.renewAccount && !selectAccount
        ? (await expiredAccount())?.loginHint
        : undefined,
  })
}

/**
 * Renews an expired account token in a popup, so the page that needed it keeps
 * its drafts. Returns nothing when no expired token names an account: rejected
 * or missing credentials recover through ordinary sign-in.
 */
export async function startPopupRenewal(
  returnTo: string,
): Promise<AccountReauthRequest | undefined> {
  const account = await expiredAccount()
  if (!account) return
  emitEvent('account.authentication.recovery', { outcome: 'started', reason: 'token_expired' })
  return openPopupRenewal(returnTo, account.loginHint)
}

async function openPopupRenewal(returnTo: string, loginHint?: string) {
  return popupRequest(
    await startAuthorizationFlow('renew', safeReturnTo(returnTo, '/account'), {
      popup: true,
      loginHint,
    }),
  )
}

function popupRequest(authorizeUrl: URL): AccountReauthRequest {
  const state = authorizeUrl.searchParams.get('state')
  if (!state) throw new Error('Popup authorization state is missing')
  return { url: authorizeUrl.toString(), state }
}

/** The account whose stored token has reached its own expiry. */
async function expiredAccount() {
  const stored = storedTokens((await useAuthorizationSession()).data)
  if (!stored || usable(stored)) return
  const subject = stored.claims.sub
  const hint = (await useAccountHintSession()).data
  return { loginHint: hint.subject === subject ? hint.username : undefined }
}

/** Remembers how the provider names the signed-in account. */
export async function rememberAccountHint(username: string) {
  const stored = storedTokens((await useAuthorizationSession()).data)
  const subject = stored?.claims.sub
  if (!subject) return
  const hint = await useAccountHintSession()
  if (hint.data.subject === subject && hint.data.username === username) return
  hint.update({ subject, username })
}

/** Clear rejected account credentials before starting ordinary top-level sign-in. */
export async function restartAccountSignIn(returnTo: string) {
  await clearAuthorizationCookie()
  emitEvent('account.authentication.recovery', { outcome: 'started', reason: 'session_invalid' })
  return startSignIn(returnTo)
}

/**
 * Starts a normal sign-in that asks the provider to show account selection.
 * It deliberately uses no prior-account login hint and no subject binding.
 */
export async function startAccountSwitch(returnTo = '/account/profile') {
  return redirect(await startSignIn(returnTo, { selectAccount: true }))
}

export async function startReauthorization(
  returnTo: string | undefined,
  purpose: 'password' | 'account' | 'mfa' = 'password',
  requirements: ReauthenticationRequirements,
) {
  return redirect(
    await startAuthorizationFlow(
      'reauth',
      safeReturnTo(returnTo, '/?message=reauthenticated'),
      { reauthPurpose: purpose, requirements },
    ),
  )
}

/**
 * Starts the same bounded reauthentication, but keeps the browser in the
 * account-center popup. The callback posts a small state-bound result to the
 * configured Login application origin instead of navigating the whole page.
 */
export async function startPopupReauthorization(
  returnTo: string | undefined,
  purpose: 'password' | 'account' | 'mfa' = 'password',
  requirements: ReauthenticationRequirements,
): Promise<AccountReauthRequest> {
  return popupRequest(
    await startAuthorizationFlow(
      'reauth',
      safeReturnTo(returnTo, '/?message=reauthenticated'),
      { reauthPurpose: purpose, requirements, popup: true },
    ),
  )
}

/** Retries only the sealed pending flow, with a fresh state and PKCE verifier. */
export async function restartPopupReauthorization(state: string) {
  const flow = await useOAuthFlowSession(state)
  if (!state || flow.data.mode !== 'reauth' || !flow.data.popup ||
      !flow.data.state || !constantTimeEqual(state, flow.data.state) ||
      !flow.data.reauth_requirements) {
    return undefined
  }
  flow.clear()
  return startPopupReauthorization(
    flow.data.return_to,
    flow.data.reauth_purpose,
    flow.data.reauth_requirements,
  )
}

/** Retries a pending renewal popup, with a fresh state and PKCE verifier. */
export async function restartPopupRenewal(state: string) {
  const flow = await useOAuthFlowSession(state)
  if (!state || flow.data.mode !== 'renew' || !flow.data.state ||
      !constantTimeEqual(state, flow.data.state)) {
    return undefined
  }
  flow.clear()
  return openPopupRenewal(
    safeReturnTo(flow.data.return_to, '/account'),
    (await expiredAccount())?.loginHint,
  )
}

export function reauthenticationScope(
  purpose: 'password' | 'account' | 'mfa',
) {
  return REAUTHENTICATION_SCOPES[purpose]
}

export function reauthenticationRequestParameters(
  purpose: 'password' | 'account' | 'mfa',
  requirements: ReauthenticationRequirements,
) {
  return {
    loginHint: requirements.loginHint,
    maxAge: requirements.maxAge ?? 0,
    acrValues:
      requirements.acrValues ?? (purpose === 'mfa'
        ? AuthenticationContextClass.MultiFactor
        : AuthenticationContextClass.SingleFactor),
  }
}

/**
 * Account switching is an explicit normal sign-in mode. Reauthentication must
 * stay bound to the account that started it, so combining both is rejected
 * instead of silently weakening the subject binding.
 */
export function resolveAccountSelection(
  mode: OAuthFlowSession['mode'],
  selectAccount: boolean | undefined,
): boolean {
  if (mode === 'reauth' && selectAccount) {
    throw new Error('Reauthentication cannot switch accounts')
  }
  return mode === 'signin' && selectAccount === true
}

async function startAuthorizationFlow(
  mode: OAuthFlowSession['mode'],
  returnTo: string,
  options?: {
    reauthPurpose?: 'password' | 'account' | 'mfa'
    requirements?: ReauthenticationRequirements
    selectAccount?: boolean
    popup?: boolean
    loginHint?: string
  }
) {
  const reauthPurpose = options?.reauthPurpose ?? 'password'
  const requirements = options?.requirements
  const selectAccount = resolveAccountSelection(mode, options?.selectAccount)
  const popup = options?.popup === true
  if (popup && mode === 'signin') {
    throw new Error('Sign-in cannot use a popup')
  }
  const oauthClient = await loadOAuthClient()
  const state = randomBytes(32).toString('base64url')
  const verifier = randomBytes(48).toString('base64url')
  const challenge = createHash('sha256').update(verifier).digest('base64url')
  const redirectUri = callbackUrl(loadApplicationUrl())
  const authorizeUrl = new URL('/oauth2/authorize', publicIdentityApiUrl())
  authorizeUrl.search = new URLSearchParams({
    response_type: 'code',
    client_id: oauthClient.client_id,
    redirect_uri: redirectUri,
    scope:
      mode === 'reauth'
        ? reauthenticationScope(reauthPurpose)
        : SCOPES,
    resource: API_RESOURCE,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString()
  if (mode === 'reauth') {
    if (!requirements) {
      throw new Error('Reauthentication requires a login hint')
    }
    const parameters = reauthenticationRequestParameters(
      reauthPurpose,
      requirements,
    )
    authorizeUrl.searchParams.set('max_age', String(parameters.maxAge))
    authorizeUrl.searchParams.set('acr_values', parameters.acrValues)
    authorizeUrl.searchParams.set('login_hint', parameters.loginHint)
  } else if (selectAccount) {
    // Only the explicit switch-account mode asks the provider to choose an
    // account. It intentionally carries no prior-user hint or binding.
    authorizeUrl.searchParams.set('prompt', 'select_account')
  } else if (options?.loginHint) {
    authorizeUrl.searchParams.set('login_hint', options.loginHint)
  }

  const flow = await openOAuthFlowSession(state)
  const flowData: SelectAccountFlow = {
    state,
    verifier,
    mode,
    started_at: Date.now(),
    return_to: returnTo,
    reauth_purpose: mode === 'reauth' ? reauthPurpose : undefined,
    select_account: selectAccount ? true : undefined,
    popup: popup ? true : undefined,
    reauth_requirements: popup ? requirements : undefined,
  }
  await flow.update(flowData)

  return authorizeUrl
}

type CallbackOutcome = {
  response: Response
  outcome: 'success' | 'rejected'
  reason?: 'invalid_callback' | 'cancelled' | 'provider_error'
}

export async function finishAuthorization(request: Request) {
  const result = await finishAuthorizationInner(request)
  emitEvent('login.callback.result', {
    outcome: result.outcome,
    reason: result.reason,
    category: 'audit',
  })
  return result.response
}

async function finishAuthorizationInner(request: Request): Promise<CallbackOutcome> {
  const url = new URL(request.url)
  const code = url.searchParams.get('code')
  const returnedState = url.searchParams.get('state')
  const flow = await useOAuthFlowSession(returnedState ?? '')
  const flowState =
    typeof flow.data.state === 'string' ? flow.data.state : ''
  const flowReturnTo = safeReturnTo(flow.data.return_to, '/')
  const popupReauth = flow.data.mode !== 'signin' && flow.data.popup === true
  const stateMatches =
    !!returnedState &&
    !!flowState &&
    constantTimeEqual(returnedState, flowState)

  if (url.searchParams.has('error')) {
    if (!stateMatches) {
      return {
        response: invalidCallbackResponse(),
        outcome: 'rejected',
        reason: 'invalid_callback',
      }
    }
    await clearFailedAuthorization(flow)
    const isCancelled = url.searchParams.get('error') === 'access_denied'
    if (popupReauth) {
      return {
        response: popupAuthorizationResponse({
          state: flowState,
          returnTo: flowReturnTo,
          result: isCancelled ? 'cancelled' : 'error',
        }),
        outcome: 'rejected',
        reason: isCancelled ? 'cancelled' : 'provider_error',
      }
    }
    return {
      response: authorizationFailureResponse(
        request,
        url.searchParams.get('error'),
        url.searchParams.get('error_description'),
      ),
      outcome: 'rejected',
      reason: isCancelled ? 'cancelled' : 'provider_error',
    }
  }

  if (
    !code ||
    !stateMatches ||
    typeof flow.data.verifier !== 'string'
  ) {
    return {
      response: invalidCallbackResponse(),
      outcome: 'rejected',
      reason: 'invalid_callback',
    }
  }

  const oauthClient = await loadOAuthClient()
  let tokens: TokenResponse
  try {
    tokens = await exchangeToken(
      new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: callbackUrl(loadApplicationUrl()),
        code_verifier: flow.data.verifier,
      }),
      oauthClient.client_id,
      oauthClient.client_secret,
    )
  } catch (error) {
    if (error instanceof OAuthTokenExchangeError) {
      await clearFailedAuthorization(flow)
      const isCancelled = error.oauthError === 'access_denied'
      if (popupReauth) {
        return {
          response: popupAuthorizationResponse({
            state: flowState,
            returnTo: flowReturnTo,
            result: isCancelled ? 'cancelled' : 'error',
          }),
          outcome: 'rejected',
          reason: isCancelled ? 'cancelled' : 'provider_error',
        }
      }
      return {
        response: authorizationFailureResponse(
          request,
          error.oauthError,
          error.message,
        ),
        outcome: 'rejected',
        reason: isCancelled ? 'cancelled' : 'provider_error',
      }
    }
    throw error
  }

  const authorization = await useAuthorizationSession()
  const mode = flow.data.mode ?? 'signin'
  const existingSubject = storedTokens(authorization.data)?.claims.sub
  const granted = grantClaims(tokens)
  if (!granted) {
    await clearFailedAuthorization(flow)
    return rejectedAuthorization({
      request,
      flowState,
      flowReturnTo,
      popupReauth,
      error: 'server_error',
      description: translate(requestLocale(), 'temporaryError'),
    })
  }
  // Signing in over an expired token may come back as another account, just
  // as an explicit switch does.
  const changingAccount =
    mode === 'signin' &&
    ((flow.data as SelectAccountFlow).select_account === true ||
      (existingSubject !== undefined && existingSubject !== granted.sub))
  const returnTo = flowReturnTo
  if (mode !== 'signin') {
    // Reauthentication and renewal act for the account that is already signed
    // in. They must never replace that account with whichever subject the
    // provider happens to return for the login hint.
    if (
      !existingSubject ||
      !constantTimeEqual(existingSubject, granted.sub)
    ) {
      await clearFailedAuthorization(flow)
      return rejectedAuthorization({
        request,
        flowState,
        flowReturnTo,
        popupReauth,
        error: 'invalid_request',
        description: translate(requestLocale(), 'accountAuthenticationRequired'),
      })
    }
  }
  try {
    await authorization.update(
      mode === 'reauth'
        ? {
            elevated_access_token: tokens.access_token,
            elevated_claims: granted,
            elevated_expires_at: Date.now() + tokens.expires_in * 1000,
          }
        : {
            ...toStoredTokens(tokens, granted),
            ...(changingAccount ? NO_ELEVATION : {}),
          },
    )
  } catch (error) {
    if (!(error instanceof SessionCookieTooLargeError)) throw error
    // Redirecting on would find no session and authorize again, endlessly.
    emitEvent('login.session.store', { outcome: 'failed', reason: 'cookie_too_large' })
    await clearFailedAuthorization(flow)
    return rejectedAuthorization({
      request,
      flowState,
      flowReturnTo,
      popupReauth,
      error: 'server_error',
      description: translate(requestLocale(), 'sessionTooLarge'),
    })
  }
  if (mode === 'renew') {
    await storeAccountFlash({ message: 'renewed' })
  } else if (mode === 'reauth') {
    if (returnTo !== PASSWORD_CHANGE_CONTINUATION) {
      await storeAccountFlash({ message: 'reauthenticated' })
    }
  } else if (changingAccount) {
    // The previous account stays usable until the new grant succeeds. Only
    // then is the old account's elevated access and account-specific UI state
    // cleared, so a canceled or failed switch cannot destroy it first.
    await clearMfaSessions()
    await (await useAccountFlashSession()).clear()
  }
  await flow.clear()

  const response = popupReauth
    ? popupAuthorizationResponse({
        state: flowState,
        returnTo: flowReturnTo,
        result: 'success',
      })
    : redirect(new URL(returnTo, loadApplicationUrl()))
  return { response, outcome: 'success' }
}

const NO_ELEVATION = {
  elevated_access_token: undefined,
  elevated_claims: undefined,
  elevated_expires_at: undefined,
}

/** Ends a callback that granted nothing, in the popup or as a page. */
function rejectedAuthorization(input: {
  request: Request
  flowState: string
  flowReturnTo: string
  popupReauth: boolean
  error: string
  description: string
}): CallbackOutcome {
  return {
    response: input.popupReauth
      ? popupAuthorizationResponse({
          state: input.flowState,
          returnTo: input.flowReturnTo,
          result: 'error',
        })
      : authorizationFailureResponse(input.request, input.error, input.description),
    outcome: 'rejected',
    reason: 'provider_error',
  }
}

/**
 * Every grant requests `openid`, so its ID token names the account. The token
 * came straight from the token endpoint, whose TLS connection authenticates it
 * (OpenID Connect Core 3.1.3.7).
 */
export function grantClaims(tokens: TokenResponse): GrantClaims | undefined {
  const claims = tokenClaims(tokens.id_token)
  if (typeof claims?.sub !== 'string' || !claims.sub) return
  return {
    sub: claims.sub,
    sid: typeof claims.sid === 'string' ? claims.sid : undefined,
    scope: tokens.scope ?? '',
    acr: typeof claims.acr === 'string' ? claims.acr : undefined,
    auth_time: typeof claims.auth_time === 'number' ? claims.auth_time : undefined,
  }
}

function tokenClaims(token: string | undefined) {
  if (!token) return
  const encodedPayload = token.split('.')[1]
  if (!encodedPayload) return
  try {
    return JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8'),
    ) as Record<string, unknown>
  } catch {
    return
  }
}

function invalidCallbackResponse() {
  return new Response(translate(requestLocale(), 'oauthCallbackInvalid'), {
    status: 400,
    headers: {
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    },
  })
}

function authorizationFailureResponse(
  request: Request,
  error: string | undefined | null,
  description: string | undefined | null,
) {
  let baseUrl = request.url
  try {
    baseUrl = loadApplicationUrl()
  } catch {
    // Fall back to the request origin when runtime config is unavailable.
  }
  const destination = new URL('/authorization-error', baseUrl)
  destination.searchParams.set('error', error || 'invalid_request')
  if (description?.trim()) {
    destination.searchParams.set('error_description', description.trim())
  }
  return redirect(destination)
}

async function clearFailedAuthorization(
  flow: Awaited<ReturnType<typeof useOAuthFlowSession>>,
) {
  // An unsuccessful popup attempt does not withdraw earlier authorization.
  // Keep its sealed retry parameters until success, replacement, or cookie expiry.
  if (flow.data.mode !== 'signin' && flow.data.popup) return
  const mode = flow.data.mode === 'reauth' ? 'reauth' : 'signin'
  const switchingAccount =
    mode === 'signin' &&
    (flow.data as SelectAccountFlow).select_account === true
  await flow.clear()
  if (switchingAccount) {
    // A canceled or failed switch leaves the previous account exactly as it
    // was: the new grant never replaced it, so nothing is withdrawn here.
    return
  }
  await clearMfaUiState()
  if (mode === 'reauth') {
    await clearElevatedAuthorization()
  } else {
    await clearAuthorizationCookie()
  }
}

export async function clearAuthorizationCookie() {
  await (await useAuthorizationSession()).clear()
  await (await useAccountHintSession()).clear()
  await clearMfaSessions()
  await (await useAccountFlashSession()).clear()
}

export async function finishLogout(applicationUrl: string) {
  emitEvent('logout.local.result', { outcome: 'success', category: 'audit' })
  const authorization = await useAuthorizationSession()
  const sessionId = storedTokens(authorization.data)?.claims.sid
  const oauthClient = await loadOAuthClient()
  await authorization.clear()
  await (await useAccountHintSession()).clear()
  await clearMfaSessions()
  await (await useAccountFlashSession()).clear()
  const logoutUrl = providerLogoutUrl(
    applicationUrl,
    oauthClient.client_id,
    sessionId,
  )
  return new Response(null, {
    status: 303,
    headers: { location: logoutUrl.toString() },
  })
}

export function providerLogoutUrl(
  applicationUrl: string,
  clientId: string,
  sessionId?: string,
) {
  const logoutUrl = new URL('/openid/logout', publicIdentityApiUrl())
  const parameters = new URLSearchParams({
    client_id: clientId,
    post_logout_redirect_uri: new URL('/logout', applicationUrl).toString(),
  })
  // Among several remembered accounts, the provider ends only this session.
  if (sessionId) parameters.set('logout_hint', sessionId)
  logoutUrl.search = parameters.toString()
  return logoutUrl
}

export async function elevatedAccessToken(): Promise<AccountToken | undefined> {
  const session = await useAuthorizationSession()
  if (
    typeof session.data.elevated_access_token !== 'string' ||
    !session.data.elevated_claims ||
    typeof session.data.elevated_expires_at !== 'number' ||
    session.data.elevated_expires_at <= Date.now() + 5_000
  ) {
    return
  }
  return {
    token: session.data.elevated_access_token,
    claims: session.data.elevated_claims,
  }
}

async function clearElevatedAuthorization() {
  await (
    await useAuthorizationSession()
  ).update(NO_ELEVATION)
}

/** Account-specific MFA state: the dialog state and any pending enrollment. */
async function clearMfaSessions() {
  await (await useMfaUiSession()).clear()
  await (await useMfaEnrollmentSession()).clear()
}

export async function mfaUiState() {
  const session = await useMfaUiSession()
  return {
    totpEnabled: session.data.totp_enabled,
    enrollment: session.data.mfa_enrollment,
    recoveryCodes: session.data.regenerated_recovery_codes,
  }
}

export async function storeTotpEnabled(enabled: boolean) {
  await (await useMfaUiSession()).update({
    totp_enabled: enabled,
  })
}

export async function completeTotpStateChange(enabled: boolean) {
  await (await useMfaUiSession()).update({
    totp_enabled: enabled,
    mfa_enrollment: undefined,
    regenerated_recovery_codes: undefined,
  })
  await (await useMfaEnrollmentSession()).clear()
}

export async function storeMfaEnrollment({ enrollment_token, ...visible }: {
  secret: string
  otp_auth_uri: string
  enrollment_token: string
  recovery_codes: Array<string>
}) {
  await (await useMfaEnrollmentSession()).update({ enrollment_token })
  await (await useMfaUiSession()).update({ mfa_enrollment: visible })
}

/** The pending enrollment's token, only while its dialog state is current. */
export async function mfaEnrollmentToken(): Promise<string | undefined> {
  if (!(await useMfaUiSession()).data.mfa_enrollment) return undefined
  return (await useMfaEnrollmentSession()).data.enrollment_token
}

export async function clearMfaUiState() {
  await (await useMfaUiSession()).update({
    mfa_enrollment: undefined,
    regenerated_recovery_codes: undefined,
  })
  await (await useMfaEnrollmentSession()).clear()
}

export async function storeRegeneratedRecoveryCodes(recoveryCodes: Array<string>) {
  await (await useMfaUiSession()).update({
    regenerated_recovery_codes: recoveryCodes,
  })
}

/** The account token, or nothing once it expired: the caller then renews it. */
export async function accessToken(): Promise<AccountToken | undefined> {
  const stored = storedTokens((await useAuthorizationSession()).data)
  return stored && usable(stored)
    ? { token: stored.access_token, claims: stored.claims }
    : undefined
}

function usable(tokens: OAuthTokenSession) {
  return tokens.expires_at > Date.now() + 30_000
}

function toStoredTokens(
  tokens: TokenResponse,
  claims: GrantClaims,
): OAuthTokenSession {
  return {
    access_token: tokens.access_token,
    claims,
    expires_at: Date.now() + tokens.expires_in * 1000,
  }
}

function storedTokens(
  data: Partial<OAuthTokenSession>,
): OAuthTokenSession | undefined {
  if (
    typeof data.access_token !== 'string' ||
    typeof data.expires_at !== 'number' ||
    typeof data.claims?.sub !== 'string'
  ) {
    return
  }
  return data as OAuthTokenSession
}

export async function exchangeToken(
  body: URLSearchParams,
  clientId: string,
  clientSecret: string,
) {
  const exchangeKey = createHash('sha256')
    .update(clientId)
    .update('\0')
    .update(clientSecret)
    .update('\0')
    .update(body.toString())
    .digest('base64url')
  const pending = pendingTokenExchanges.get(exchangeKey)
  if (pending) {
    // Diagnostic detail only: the caller waits on the single real exchange.
    console.debug('oauth token exchange merged with an in-flight exchange')
    return withSpan(
      'token.exchange.wait',
      'internal',
      { 'oauth.grant_type': body.get('grant_type') ?? 'unknown' },
      async () => pending,
    )
  }

  // Exactly one real execution span and one event per authorization code
  // exchange, even when several requests are merged onto it.
  const exchange = withSpan(
    'token.exchange',
    'internal',
    { 'oauth.grant_type': body.get('grant_type') ?? 'unknown' },
    async () => {
      const result = await performTokenExchange(body, clientId, clientSecret)
      emitEvent('token.exchange.observed', {
        outcome: 'success',
        attributes: { 'oauth.grant_type': body.get('grant_type') ?? 'unknown' },
      })
      return result
    },
  ).catch((error: unknown) => {
    const reason =
      error instanceof OAuthTokenExchangeError
        ? error.oauthError ?? 'exchange_failed'
        : 'system_error'
    emitEvent('token.exchange.observed', {
      outcome: 'rejected',
      reason,
      severity: error instanceof OAuthTokenExchangeError ? 'info' : 'error',
      attributes: { 'oauth.grant_type': body.get('grant_type') ?? 'unknown' },
    })
    throw error
  })
  pendingTokenExchanges.set(exchangeKey, exchange)
  try {
    return await exchange
  } finally {
    if (pendingTokenExchanges.get(exchangeKey) === exchange) {
      pendingTokenExchanges.delete(exchangeKey)
    }
  }
}

async function performTokenExchange(
  body: URLSearchParams,
  clientId: string,
  clientSecret: string,
) {
  const response = await fetchWithSpan(
    new URL('/oauth2/token', backchannelIdentityApiUrl()),
    {
      method: 'POST',
      headers: forwardRequestContext(new Headers({
        accept: 'application/json',
        authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`,
        'content-type': 'application/x-www-form-urlencoded',
      })),
      body,
    },
  )
  const payload = (await response.json().catch(() => null)) as
    | TokenResponse
    | TokenErrorResponse
    | null
  if (!response.ok || !payload || !('access_token' in payload)) {
    const grant = body.get('grant_type') ?? 'unknown grant'
    const oauthError = payload && 'error' in payload ? payload.error?.trim() : undefined
    const description =
      payload && 'error_description' in payload
        ? payload.error_description?.trim()
        : undefined
    throw new OAuthTokenExchangeError(
      grant,
      response.status,
      oauthError,
      description,
    )
  }
  return payload
}

export function callbackUrl(applicationUrl: string) {
  return new URL('/callback', applicationUrl).toString()
}

export function safeReturnTo(value: string | undefined, fallback: string) {
  if (
    !value ||
    /[\u0000-\u001f\u007f]/.test(value) ||
    value.includes('\\') ||
    /%5c/i.test(value) ||
    !value.startsWith('/') ||
    value.startsWith('//')
  ) {
    return fallback
  }
  try {
    const url = new URL(value, 'https://identity.invalid')
    if (url.origin !== 'https://identity.invalid' || url.pathname.startsWith('//')) {
      return fallback
    }
    return `${url.pathname}${url.search}${url.hash}`
  } catch {
    return fallback
  }
}

/**
 * A tiny no-store document that answers the account-center popup. The target
 * origin is the configured Login application origin, never a caller-supplied
 * value, and the payload contains no tokens or credentials.
 */
function popupAuthorizationResponse(input: {
  state: string
  returnTo: string
  result: AccountReauthResult
}) {
  const targetOrigin = new URL(loadApplicationUrl()).origin
  const message: AccountReauthMessage = {
    type: ACCOUNT_REAUTH_MESSAGE_TYPE,
    state: input.state,
    returnTo: input.returnTo,
    result: input.result,
  }
  const nonce = randomBytes(16).toString('base64url')
  const payload = JSON.stringify(message)
    .replaceAll('<', '\\u003c')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029')
  // When a popup cannot open, the explicit top-level fallback reaches this same document. In
  // that case it resumes the safe continuation instead of leaving a blank page.
  const fallback =
    input.result === 'success' ? input.returnTo : '/account/security'
    const html = `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Identity</title></head><body><script nonce="${nonce}">(()=>{const message=${payload};if(window.opener&&!window.opener.closed){window.opener.postMessage(message,${JSON.stringify(targetOrigin)})}else{window.location.replace(${JSON.stringify(fallback)})}})()</script></body></html>`
  return new Response(html, {
    status: 200,
    headers: {
      'cache-control': 'no-store',
      pragma: 'no-cache',
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      // Observability reads the completed popup result without parsing HTML.
      'x-identity-reauth-result': input.result,
    },
  })
}

function redirect(location: URL) {
  return new Response(null, {
    status: 302,
    headers: {
      location: location.toString(),
      'cache-control': 'no-store',
    },
  })
}

function constantTimeEqual(left: string, right: string) {
  const leftBytes = Buffer.from(left)
  const rightBytes = Buffer.from(right)
  return (
    leftBytes.length === rightBytes.length &&
    timingSafeEqual(leftBytes, rightBytes)
  )
}
