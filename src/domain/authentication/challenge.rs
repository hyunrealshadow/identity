//! Short-lived verification state, independent of any authentication SDK.
use std::{fmt, time::Duration};

use jiff::Timestamp;

use super::{
    LoginStatus,
    model::{ChallengeOid, EmailVerificationOid, LoginOid, SessionOid},
};
use crate::{
    email::OutboundEmail,
    user::{PasskeyRecord, Password, RecoveryCodeCredentialData, UserOid},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeMethod {
    Passkey,
    Totp,
    SmsOtp,
    EmailOtp,
}

impl ChallengeMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::SmsOtp => "sms_otp",
            Self::EmailOtp => "email_otp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengePurpose {
    Authentication,
    CredentialRegistration,
    /// Replacing a forgotten password from the sign-in flow.
    PasswordReset,
    /// Verifying the email address of an account being created from the
    /// sign-in flow. No account exists yet, so the challenge has no user.
    Registration,
    /// Verifying an account's address, or a new address that replaces it,
    /// from a link that needs no session.
    EmailVerification,
    /// Setting the first password of an account an administrator created.
    Invitation,
}

impl ChallengePurpose {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::CredentialRegistration => "credential_registration",
            Self::PasswordReset => "password_reset",
            Self::Registration => "registration",
            Self::EmailVerification => "email_verification",
            Self::Invitation => "invitation",
        }
    }
}

/// The interaction that authorizes the challenge, not just the target account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengeBinding {
    Login(LoginOid),
    Session(SessionOid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChallengeContext {
    pub user_oid: UserOid,
    pub binding: ChallengeBinding,
    pub method: ChallengeMethod,
    pub purpose: ChallengePurpose,
}

/// Ceremony state and recovery codes for a pending passkey registration.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyRegistrationPayload {
    pub ceremony_state: Box<[u8]>,
    pub recovery_codes: Vec<RecoveryCodeCredentialData>,
}

impl fmt::Debug for PasskeyRegistrationPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyRegistrationPayload")
            .field("ceremony_state", &"[REDACTED]")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .finish()
    }
}

/// Ceremony state and candidate credentials for a pending passkey authentication.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyAuthenticationPayload {
    pub ceremony_state: Box<[u8]>,
    pub credentials: Vec<PasskeyRecord>,
}

impl fmt::Debug for PasskeyAuthenticationPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasskeyAuthenticationPayload")
            .field("ceremony_state", &"[REDACTED]")
            .field(
                "credentials",
                &format!("[{} credentials]", self.credentials.len()),
            )
            .finish()
    }
}

/// Sealed TOTP enrollment token bound to a login interaction.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpEnrollmentPayload {
    pub enrollment_token: String,
}

impl fmt::Debug for TotpEnrollmentPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpEnrollmentPayload")
            .field("enrollment_token", &"[REDACTED]")
            .finish()
    }
}

/// Typed verifier payload for outbound delivery challenges.
#[derive(Clone, PartialEq, Eq)]
pub enum DeliveryVerifier {
    EmailOtp {
        code: String,
        link: String,
    },
    PasswordReset {
        link: String,
    },
    Registration {
        link: Option<String>,
        email: String,
        email_normalized: String,
    },
}

impl fmt::Debug for DeliveryVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmailOtp { .. } => formatter
                .debug_struct("DeliveryVerifier::EmailOtp")
                .field("code", &"[REDACTED]")
                .field("link", &"[REDACTED]")
                .finish(),
            Self::PasswordReset { .. } => formatter
                .debug_struct("DeliveryVerifier::PasswordReset")
                .field("link", &"[REDACTED]")
                .finish(),
            Self::Registration {
                link,
                email,
                email_normalized,
            } => formatter
                .debug_struct("DeliveryVerifier::Registration")
                .field("link", &link.as_ref().map(|_| "[REDACTED]"))
                .field("email", email)
                .field("email_normalized", email_normalized)
                .finish(),
        }
    }
}

/// Persisted state for an outbound delivery challenge. What was sent is kept
/// beside it as a [`DeliveryCounter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryChallengeState {
    pub code_expires_at: Timestamp,
    pub verifier: Option<DeliveryVerifier>,
}

/// Strongly typed payload carried by [`AuthenticationChallenge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengePayload {
    PasskeyRegistration(PasskeyRegistrationPayload),
    PasskeyAuthentication(PasskeyAuthenticationPayload),
    TotpEnrollment(TotpEnrollmentPayload),
    Delivery(DeliveryChallengeState),
}

/// Opaque verifier state. Never return it to the browser or include it in logs.
/// OTP implementations must store a protected verifier, never a plaintext code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationChallenge {
    pub oid: ChallengeOid,
    pub payload: ChallengePayload,
    pub expires_at: Timestamp,
}

/// Interaction target for an outbound delivery challenge.
/// `user_oid` is `None` while the login conceals whether an account matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeliveryChallengeContext {
    pub user_oid: Option<UserOid>,
    pub binding: ChallengeBinding,
    pub method: ChallengeMethod,
    pub purpose: ChallengePurpose,
}

/// How often the email (or text message) of one challenge may be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryPolicy {
    /// Minimum time between two sends.
    pub resend_interval: Duration,
    /// Sends allowed per [`Self::window`], or over the challenge's whole life
    /// without one. `None` allows any number.
    pub max_sends: Option<i32>,
    /// The span `max_sends` is counted over. It starts with the first send
    /// and restarts once it has passed.
    pub window: Option<Duration>,
}

/// What was sent for a challenge so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryCounter {
    pub sent_at: Timestamp,
    pub send_count: i32,
    pub window_started_at: Timestamp,
}

/// Whether another send is admitted by a [`DeliveryPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryDecision {
    /// Send now; store this counter with the new verifier.
    Admit(DeliveryCounter),
    TooSoon {
        available_at: Timestamp,
    },
    LimitReached,
}

fn after(at: Timestamp, span: Duration) -> Timestamp {
    at.checked_add(span).unwrap_or(Timestamp::MAX)
}

impl DeliveryPolicy {
    /// When the next send is admitted after the one counted in `counter`.
    #[must_use]
    pub fn resend_available_at(&self, counter: &DeliveryCounter) -> Timestamp {
        after(counter.sent_at, self.resend_interval)
    }

    /// Decide on a send at `now` after the sends counted in `previous`.
    #[must_use]
    pub fn admit(&self, previous: Option<&DeliveryCounter>, now: Timestamp) -> DeliveryDecision {
        let Some(previous) = previous else {
            return DeliveryDecision::Admit(DeliveryCounter {
                sent_at: now,
                send_count: 1,
                window_started_at: now,
            });
        };
        let window_open = self
            .window
            .is_none_or(|window| now < after(previous.window_started_at, window));
        if window_open
            && self
                .max_sends
                .is_some_and(|max_sends| previous.send_count >= max_sends)
        {
            return DeliveryDecision::LimitReached;
        }
        let available_at = self.resend_available_at(previous);
        if now < available_at {
            return DeliveryDecision::TooSoon { available_at };
        }
        DeliveryDecision::Admit(if window_open {
            DeliveryCounter {
                sent_at: now,
                send_count: previous.send_count.saturating_add(1),
                window_started_at: previous.window_started_at,
            }
        } else {
            DeliveryCounter {
                sent_at: now,
                send_count: 1,
                window_started_at: now,
            }
        })
    }
}

/// Admission policy and newly generated verifier for an outbound challenge.
#[derive(Debug, Clone)]
pub struct DeliveryChallengeRequest {
    pub now: Timestamp,
    pub policy: DeliveryPolicy,
    pub code_expires_at: Timestamp,
    pub required_login_status: Option<LoginStatus>,
    pub verifier: Option<DeliveryVerifier>,
    /// Keep any previously stored verifier intact instead of overwriting it
    /// when a resend's message failed to compose.
    pub preserve_verifier: bool,
    /// When set for a user-bound challenge, verify under a row lock that the
    /// account is still enabled, verified, and owns this address.
    pub expected_email_normalized: Option<String>,
}

/// Outcome of an atomic outbound challenge admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryChallengeAdmission {
    Admitted {
        sent_at: Timestamp,
        send_count: i32,
        resend_available_at: Timestamp,
    },
    TooSoon {
        available_at: Timestamp,
    },
    LimitReached,
    InvalidState,
}

/// Current outbound challenge delivery status for an active interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryChallengeStatus {
    pub sent_at: Timestamp,
    pub send_count: i32,
}

// ─── Account-Bound Email Verification ───────────────────────────────────────

pub const EMAIL_VERIFICATION_RESEND_INTERVAL: Duration = Duration::from_secs(60);
pub const MAX_EMAIL_VERIFICATION_SENDS: i32 = 5;
pub const EMAIL_VERIFICATION_SEND_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

pub const EMAIL_VERIFICATION_DELIVERY: DeliveryPolicy = DeliveryPolicy {
    resend_interval: EMAIL_VERIFICATION_RESEND_INTERVAL,
    max_sends: Some(MAX_EMAIL_VERIFICATION_SENDS),
    window: Some(EMAIL_VERIFICATION_SEND_WINDOW),
};

/// Active address verification waiting for its link to be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailVerification {
    pub oid: EmailVerificationOid,
    pub user_oid: UserOid,
    pub email: String,
    pub email_normalized: String,
    /// `true` when confirming replaces the account's current address rather
    /// than verifying the address already stored on it.
    pub changes_email: bool,
    pub sent_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct EmailVerificationRequest {
    pub user_oid: UserOid,
    pub email: String,
    pub email_normalized: String,
    pub token_digest: String,
    pub message: OutboundEmail,
    pub now: Timestamp,
    pub expires_at: Timestamp,
    pub delivery: DeliveryPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailVerificationAdmission {
    Admitted {
        verification: EmailVerification,
        resend_available_at: Timestamp,
    },
    TooSoon {
        available_at: Timestamp,
    },
    LimitReached,
    AlreadyVerified,
    EmailExists,
    UserNotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailVerificationOutcome {
    Verified {
        user_oid: UserOid,
        email: String,
        changed: bool,
    },
    Invalid,
    EmailExists,
}

// ─── User Invitation & Self-Registration Outcomes ───────────────────────────

/// Outcome of accepting an invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvitationAcceptance {
    Accepted {
        user_oid: UserOid,
    },
    /// Unknown, expired, already used, or no longer matching the account.
    Invalid,
}

/// The account a registration link creates, ready to store.
///
/// `Debug` is manually implemented to redact the password hash.
pub struct NewAccount {
    pub login_oid: LoginOid,
    /// The registration challenge whose link was followed; it is used up.
    pub challenge_oid: ChallengeOid,
    pub username: String,
    pub username_normalized: String,
    pub email: String,
    pub email_normalized: String,
    pub password: Password,
}

impl fmt::Debug for NewAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewAccount")
            .field("login_oid", &self.login_oid)
            .field("challenge_oid", &self.challenge_oid)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of creating an account from a registration link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationOutcome {
    Registered,
    /// The link was used, replaced, or expired, or the login moved on.
    LinkInvalid,
    UsernameExists,
    EmailExists,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, OpaquePasskeyKey,
        PasskeyCredentialId, PasskeyName, PasskeyOid, PasskeySummary,
    };

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(1_800_000_000 + seconds).expect("valid time")
    }

    const DAILY: DeliveryPolicy = DeliveryPolicy {
        resend_interval: Duration::from_secs(60),
        max_sends: Some(2),
        window: Some(Duration::from_secs(3600)),
    };

    #[test]
    fn sends_wait_for_the_interval_and_stop_at_the_limit_until_the_window_passes() {
        let DeliveryDecision::Admit(first) = DAILY.admit(None, at(0)) else {
            panic!("first send is admitted");
        };
        assert_eq!(
            DAILY.admit(Some(&first), at(30)),
            DeliveryDecision::TooSoon {
                available_at: at(60)
            }
        );
        let DeliveryDecision::Admit(second) = DAILY.admit(Some(&first), at(60)) else {
            panic!("second send is admitted");
        };
        assert_eq!((second.send_count, second.window_started_at), (2, at(0)));
        assert_eq!(
            DAILY.admit(Some(&second), at(600)),
            DeliveryDecision::LimitReached
        );
        let DeliveryDecision::Admit(renewed) = DAILY.admit(Some(&second), at(3600)) else {
            panic!("a new window admits again");
        };
        assert_eq!(
            (renewed.send_count, renewed.window_started_at),
            (1, at(3600))
        );
    }

    #[test]
    fn without_a_window_the_limit_holds_for_the_challenge_and_none_means_unlimited() {
        let lifetime = DeliveryPolicy {
            window: None,
            ..DAILY
        };
        let counter = DeliveryCounter {
            sent_at: at(0),
            send_count: 2,
            window_started_at: at(0),
        };
        assert_eq!(
            lifetime.admit(Some(&counter), at(86_400)),
            DeliveryDecision::LimitReached
        );
        let unlimited = DeliveryPolicy {
            max_sends: None,
            ..lifetime
        };
        assert!(matches!(
            unlimited.admit(Some(&counter), at(86_400)),
            DeliveryDecision::Admit(DeliveryCounter { send_count: 3, .. })
        ));
    }

    #[test]
    fn challenge_payloads_redact_secrets_in_debug() {
        let reg = PasskeyRegistrationPayload {
            ceremony_state: b"secret-ceremony-bytes".to_vec().into_boxed_slice(),
            recovery_codes: vec![RecoveryCodeCredentialData {
                secret: Password::Argon2(Argon2Password {
                    hash: "secret-recovery-hash".to_owned(),
                    salt: "salt".to_owned(),
                    options: Argon2Options {
                        variant: Argon2Variant::Argon2id,
                        version: Argon2Version::Argon2013,
                        time_cost: 1,
                        memory_cost: 8,
                        parallelism: 1,
                    },
                }),
            }],
        };
        assert!(!format!("{reg:?}").contains("secret-ceremony-bytes"));
        assert!(!format!("{reg:?}").contains("secret-recovery-hash"));

        let auth = PasskeyAuthenticationPayload {
            ceremony_state: b"secret-auth-bytes".to_vec().into_boxed_slice(),
            credentials: vec![PasskeyRecord {
                summary: PasskeySummary {
                    oid: PasskeyOid::generate(),
                    credential_id: PasskeyCredentialId::new("cred-id").unwrap(),
                    name: PasskeyName::new("Laptop").unwrap(),
                },
                key: OpaquePasskeyKey::new(b"secret-cose-key".to_vec()),
            }],
        };
        assert!(!format!("{auth:?}").contains("secret-auth-bytes"));
        assert!(!format!("{auth:?}").contains("secret-cose-key"));

        let totp = TotpEnrollmentPayload {
            enrollment_token: "secret-totp-token".to_owned(),
        };
        assert!(!format!("{totp:?}").contains("secret-totp-token"));

        let email_otp = DeliveryVerifier::EmailOtp {
            code: "secret-otp-code".to_owned(),
            link: "secret-otp-link".to_owned(),
        };
        assert!(!format!("{email_otp:?}").contains("secret-otp-code"));
        assert!(!format!("{email_otp:?}").contains("secret-otp-link"));

        let reset = DeliveryVerifier::PasswordReset {
            link: "secret-reset-link".to_owned(),
        };
        assert!(!format!("{reset:?}").contains("secret-reset-link"));

        let signup = DeliveryVerifier::Registration {
            link: Some("secret-reg-link".to_owned()),
            email: "ada@example.test".to_owned(),
            email_normalized: "ada@example.test".to_owned(),
        };
        let signup_dbg = format!("{signup:?}");
        assert!(!signup_dbg.contains("secret-reg-link"));
        assert!(signup_dbg.contains("ada@example.test"));
    }
}
