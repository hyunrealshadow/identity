import type { MessageKey } from '#/lib/i18n'
import { auditChangeValueText } from './audit-presentation'

type Translate = (key: MessageKey, values?: Record<string, string | number>) => string

export interface AuditSettingChange {
  path: string
  label: string
  before: string
  after: string
  /** The audit keeps only a digest of the value, so its text says nothing. */
  redacted: boolean
}

interface SettingPresentation {
  label: MessageKey
  /** Names the group when the label alone is ambiguous. */
  section?: MessageKey
  unit?: MessageKey
  values?: Readonly<Record<string, MessageKey>>
}

const HASHING = { section: 'settingsHashingSection' } as const
const PAR = { section: 'settingsParSection' } as const
const DEVICE = { section: 'settingsDeviceSection' } as const
const EMAIL_AUTHENTICATION = { section: 'settingsEmailAuthenticationSection' } as const

/** Recorded setting paths; an unlisted path is shown as recorded. */
const SETTINGS: Readonly<Record<string, SettingPresentation>> = {
  // Authentication
  'sign_in.identifier_enumeration_allowed': { label: 'settingsIdentifierEnumeration' },
  'sign_in.email_sign_in_enabled': { label: 'settingsEmailSignIn' },
  'sign_in.password_reset_enabled': { label: 'settingsPasswordReset' },
  'sign_in.registration_enabled': { label: 'settingsRegistration' },
  'sign_in.max_failed_attempts': {
    label: 'settingsMaxFailedAttempts',
    unit: 'settingsUnitAttempts',
  },
  'sign_in.lockout_duration_minutes': {
    label: 'settingsLockoutDuration',
    unit: 'settingsUnitMinutes',
  },
  'password.breached_check_enabled': { label: 'settingsBreachedPasswordCheck' },
  'password.min_length': { label: 'settingsPasswordMinLength', unit: 'settingsUnitCharacters' },
  'password.max_age_days': { label: 'settingsPasswordMaxAge', unit: 'settingsUnitDays' },
  'password.history_count': { label: 'settingsPasswordHistory' },
  'password.hash_options.argon2.time_cost': { ...HASHING, label: 'settingsHashingTimeCost' },
  'password.hash_options.argon2.memory_cost': {
    ...HASHING,
    label: 'settingsHashingMemoryCost',
    unit: 'settingsUnitKib',
  },
  'password.hash_options.argon2.parallelism': { ...HASHING, label: 'settingsHashingParallelism' },
  // Session
  lifetime_hours: { label: 'settingsSessionLifetime', unit: 'settingsUnitHours' },
  elevated_authentication_lifetime_minutes: {
    label: 'settingsElevatedAuthenticationLifetime',
    unit: 'settingsUnitMinutes',
  },
  recent_authentication_lifetime_minutes: {
    label: 'settingsRecentAuthenticationLifetime',
    unit: 'settingsUnitMinutes',
  },
  login_lifetime_minutes: { label: 'settingsLoginLifetime', unit: 'settingsUnitMinutes' },
  // Protocol
  oauth_version: { label: 'settingsOAuthVersion' },
  default_access_token_format: { label: 'settingsAccessTokenFormat' },
  'pushed_authorization.require_pushed_authorization_requests': { label: 'settingsRequirePar' },
  'pushed_authorization.request_ttl_seconds': {
    ...PAR,
    label: 'settingsParLifetime',
    unit: 'settingsUnitSeconds',
  },
  'device_authorization.request_ttl_seconds': {
    ...DEVICE,
    label: 'settingsDeviceLifetime',
    unit: 'settingsUnitSeconds',
  },
  'device_authorization.polling_interval_seconds': {
    ...DEVICE,
    label: 'settingsDeviceInterval',
    unit: 'settingsUnitSeconds',
  },
  'dynamic_registration.enabled': { label: 'settingsDynamicRegistration' },
  'tokens.access_token_lifetime_seconds': {
    label: 'settingsAccessTokenLifetime',
    unit: 'settingsUnitSeconds',
  },
  'tokens.id_token_lifetime_seconds': {
    label: 'settingsIdTokenLifetime',
    unit: 'settingsUnitSeconds',
  },
  'tokens.refresh_token_lifetime_days': {
    label: 'settingsRefreshTokenLifetime',
    unit: 'settingsUnitDays',
  },
  'tokens.authorization_code_lifetime_seconds': {
    label: 'settingsAuthorizationCodeLifetime',
    unit: 'settingsUnitSeconds',
  },
  // Email delivery
  enabled: { label: 'settingsEmailEnabled' },
  host: { label: 'settingsEmailHost' },
  port: { label: 'settingsEmailPort' },
  security: {
    label: 'settingsEmailSecurity',
    values: {
      tls: 'settingsEmailSecurityTls',
      start_tls: 'settingsEmailSecurityStartTls',
      none: 'settingsEmailSecurityNone',
    },
  },
  sender_address: { label: 'settingsEmailSenderAddress' },
  sender_name: { label: 'settingsEmailSenderName' },
  'authentication.method': {
    ...EMAIL_AUTHENTICATION,
    label: 'settingsEmailAuthenticationMethod',
    values: {
      none: 'settingsEmailMethodNone',
      password: 'settingsEmailMethodPassword',
      xoauth2: 'settingsEmailMethodXoauth2',
    },
  },
  'authentication.username': { ...EMAIL_AUTHENTICATION, label: 'settingsEmailUsername' },
  'authentication.token_endpoint': { ...EMAIL_AUTHENTICATION, label: 'settingsEmailTokenEndpoint' },
  'authentication.client_id': { ...EMAIL_AUTHENTICATION, label: 'settingsEmailClientId' },
  'authentication.grant': {
    ...EMAIL_AUTHENTICATION,
    label: 'settingsEmailGrant',
    values: {
      refresh_token: 'settingsEmailGrantRefreshToken',
      client_credentials: 'settingsEmailGrantClientCredentials',
    },
  },
  'authentication.scope': { ...EMAIL_AUTHENTICATION, label: 'settingsEmailScope' },
  // Email policy
  sign_in_code_lifetime_minutes: {
    label: 'settingsEmailPolicySignInCodeLifetime',
    unit: 'settingsUnitMinutes',
  },
  password_reset_lifetime_minutes: {
    label: 'settingsEmailPolicyPasswordResetLifetime',
    unit: 'settingsUnitMinutes',
  },
  registration_lifetime_minutes: {
    label: 'settingsEmailPolicyRegistrationLifetime',
    unit: 'settingsUnitMinutes',
  },
  email_verification_lifetime_hours: {
    label: 'settingsEmailPolicyVerificationLifetime',
    unit: 'settingsUnitHours',
  },
  user_invitation_lifetime_days: {
    label: 'settingsEmailPolicyInvitationLifetime',
    unit: 'settingsUnitDays',
  },
  resend_interval_seconds: {
    label: 'settingsEmailPolicyResendInterval',
    unit: 'settingsUnitSeconds',
  },
  login_max_sends: { label: 'settingsEmailPolicyLoginMaxSends', unit: 'settingsUnitEmails' },
  verification_max_sends: {
    label: 'settingsEmailPolicyVerificationMaxSends',
    unit: 'settingsUnitEmails',
  },
  verification_send_window_hours: {
    label: 'settingsEmailPolicyVerificationSendWindow',
    unit: 'settingsUnitHours',
  },
}

const TEMPLATE_PATH = /^(?:default|translations\.(.+))\.(subject|html)$/u
/** A stored secret; its change is recorded as a change of its own. */
const SECRET_PLACEHOLDER = '[redacted]'

function leaves(value: unknown, path = '', found = new Map<string, unknown>()) {
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const [key, item] of Object.entries(value)) leaves(item, path ? `${path}.${key}` : key, found)
  } else if (path) {
    found.set(path, value)
  }
  return found
}

function valueText(value: unknown, setting: SettingPresentation | undefined, t: Translate): string {
  if (typeof value === 'boolean') return t(value ? 'auditChangeOn' : 'auditChangeOff')
  if (typeof value === 'string' && setting?.values && Object.hasOwn(setting.values, value)) {
    return t(setting.values[value])
  }
  const text = auditChangeValueText(value, t('auditChangeEmpty'))
  return typeof value === 'number' && setting?.unit ? `${text} ${t(setting.unit)}` : text
}

function settingLabel(path: string, t: Translate): string {
  const template = TEMPLATE_PATH.exec(path)
  if (template) {
    const label = t(
      template[2] === 'subject' ? 'settingsEmailTemplateSubject' : 'settingsEmailTemplateHtml',
    )
    return template[1] ? `${label} - ${template[1]}` : label
  }
  if (!Object.hasOwn(SETTINGS, path)) return path
  const { label, section } = SETTINGS[path]
  return section ? `${t(section)} - ${t(label)}` : t(label)
}

/** The individual settings that differ between two recorded groups. */
export function auditSettingChanges(
  oldValue: unknown,
  newValue: unknown,
  t: Translate,
): AuditSettingChange[] {
  const before = leaves(oldValue)
  const after = leaves(newValue)
  return [...new Set([...before.keys(), ...after.keys()])].flatMap((path) => {
    const old = before.get(path) ?? null
    const next = after.get(path) ?? null
    if (JSON.stringify(old) === JSON.stringify(next)) return []
    if (old === SECRET_PLACEHOLDER || next === SECRET_PLACEHOLDER) return []
    const setting = Object.hasOwn(SETTINGS, path) ? SETTINGS[path] : undefined
    return {
      path,
      label: settingLabel(path, t),
      before: valueText(old, setting, t),
      after: valueText(next, setting, t),
      redacted: TEMPLATE_PATH.exec(path)?.[2] === 'html',
    }
  })
}
