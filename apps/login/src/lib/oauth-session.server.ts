import { createHash } from 'node:crypto'
import { getCookies } from '@tanstack/react-start/server'

import { loadSessionSecret } from './runtime-config.server'
import { createSessionCookie, type SessionCookie } from './session-cookie.server'

const AUTH_SESSION_NAME = '__Host-login.account'
const FLOW_SESSION_PREFIX = '__Host-login.oauth.'
const ACCOUNT_HINT_SESSION_NAME = '__Host-login.account-hint'
const MFA_UI_SESSION_NAME = '__Host-login.mfa-ui'
const MFA_ENROLLMENT_SESSION_NAME = '__Host-login.mfa-enrollment'
const ACCOUNT_FLASH_SESSION_NAME = '__Host-login.flash'
const AUTH_SESSION_MAX_AGE = 30 * 24 * 60 * 60
const FLOW_SESSION_MAX_AGE = 10 * 60
/** Authorization flows one browser may have pending, for example in several tabs. */
const MAX_PENDING_FLOWS = 5
const MFA_UI_SESSION_MAX_AGE = 15 * 60
const ACCOUNT_FLASH_SESSION_MAX_AGE = 5 * 60

export interface OAuthFlowSession {
  state: string
  verifier: string
  /**
   * `renew` replaces an expired account token for the account that held it,
   * in a popup so the page keeps its drafts.
   */
  mode: 'signin' | 'reauth' | 'renew'
  started_at: number
  return_to: string
  reauth_purpose?: 'password' | 'account' | 'mfa'
  /**
   * Requested by the account-center popup. Its callback answers the opener
   * window instead of navigating the whole page.
   */
  popup?: boolean
  reauth_requirements?: {
    loginHint: string
    acrValues?: string
    maxAge?: number
  }
}

/**
 * What Login needs to know about a grant. It is read once from the token
 * response: the access token may be opaque, and an ID token is too large to keep
 * in a cookie when it carries a post-quantum signature.
 */
export interface GrantClaims {
  sub: string
  /** The provider session, which sign-out names as `logout_hint`. */
  sid?: string
  scope: string
  acr?: string
  auth_time?: number
}

export interface OAuthTokenSession {
  access_token: string
  claims: GrantClaims
  expires_at: number
  elevated_access_token?: string
  elevated_claims?: GrantClaims
  elevated_expires_at?: number
}

/** The account behind the stored tokens, as the provider's `login_hint` names it. */
export interface AccountHintSession {
  subject: string
  username: string
}

export interface MfaUiSession {
  totp_enabled?: boolean
  /** What the setup dialog shows; the enrollment token is kept apart. */
  mfa_enrollment?: {
    secret: string
    otp_auth_uri: string
    recovery_codes: Array<string>
  }
  regenerated_recovery_codes?: Array<string>
}

/**
 * The sealed token that completes a pending authenticator enrollment. It
 * carries the pending credential and recovery codes and outgrows a single
 * cookie, so it spans chunks of its own, never shares them with the dialog
 * state and never reaches the browser's page data.
 */
export interface MfaEnrollmentSession {
  enrollment_token?: string
}

export interface AccountFlashSession {
  message?: 'saved' | 'reauthenticated' | 'renewed' | 'verificationSent'
  error?: string
  fields?: Record<string, string>
}

export async function useAuthorizationSession() {
  return createSessionCookie<OAuthTokenSession>({
    name: AUTH_SESSION_NAME,
    password: await sessionPassword('authorization'),
    maxAge: AUTH_SESSION_MAX_AGE,
  })
}

/**
 * The pending flow of one `state`. Each flow has its own cookie, so tabs that
 * authorize at the same time do not replace each other's verifier.
 */
export async function useOAuthFlowSession(state: string) {
  return flowSession(`${FLOW_SESSION_PREFIX}${flowId(state)}`)
}

/** Opens the flow of a new `state`, dropping the oldest abandoned ones. */
export async function openOAuthFlowSession(state: string) {
  const pending = await Promise.all(
    Object.keys(getCookies())
      .filter((name) => name.startsWith(FLOW_SESSION_PREFIX))
      .map((name) => flowSession(name)),
  )
  pending
    .sort((left, right) => (right.data.started_at ?? 0) - (left.data.started_at ?? 0))
    .slice(MAX_PENDING_FLOWS - 1)
    .forEach((flow) => flow.clear())
  return useOAuthFlowSession(state)
}

async function flowSession(name: string) {
  return createSessionCookie<OAuthFlowSession>({
    name,
    password: await sessionPassword('oauth-flow'),
    maxAge: FLOW_SESSION_MAX_AGE,
  })
}

function flowId(state: string) {
  return createHash('sha256').update(state).digest('hex').slice(0, 16)
}

export async function useAccountHintSession() {
  return createSessionCookie<AccountHintSession>({
    name: ACCOUNT_HINT_SESSION_NAME,
    password: await sessionPassword('account-hint'),
    maxAge: AUTH_SESSION_MAX_AGE,
  })
}

export async function useMfaUiSession() {
  return createSessionCookie<MfaUiSession>({
    name: MFA_UI_SESSION_NAME,
    password: await sessionPassword('mfa-ui'),
    maxAge: MFA_UI_SESSION_MAX_AGE,
  })
}

export async function useMfaEnrollmentSession() {
  return createSessionCookie<MfaEnrollmentSession>({
    name: MFA_ENROLLMENT_SESSION_NAME,
    password: await sessionPassword('mfa-enrollment'),
    maxAge: MFA_UI_SESSION_MAX_AGE,
    // Identity seals the token itself, so sealing it again cannot shrink it.
    maxChunks: 3,
  })
}

export async function useAccountFlashSession() {
  return createSessionCookie<AccountFlashSession>({
    name: ACCOUNT_FLASH_SESSION_NAME,
    password: await sessionPassword('account-flash'),
    maxAge: ACCOUNT_FLASH_SESSION_MAX_AGE,
  })
}

export async function storeAccountFlash(value: AccountFlashSession) {
  ;(await useAccountFlashSession()).update(value)
}

export async function consumeAccountFlash() {
  const session = await useAccountFlashSession()
  const value: AccountFlashSession = {
    message: session.data.message,
    error: session.data.error,
    fields: session.data.fields,
  }
  session.clear()
  return value
}

export function deriveSessionPassword(sessionSecret: string, purpose: string) {
  return createHash('sha256')
    .update('login.cookie:v1\0', 'utf8')
    .update(purpose, 'utf8')
    .update('\0', 'utf8')
    .update(sessionSecret, 'utf8')
    .digest('hex')
}

async function sessionPassword(purpose: string) {
  return deriveSessionPassword(await loadSessionSecret(), purpose)
}

export type { SessionCookie }
