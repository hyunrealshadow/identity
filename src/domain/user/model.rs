use std::{collections::BTreeSet, fmt, str::FromStr};

use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    email::{EmailDeliveryReport, OutboundEmail},
    global_id::{GlobalId, kind},
};

pub type UserOid = GlobalId<kind::User>;

/// Something the account must do at its next sign-in before a session is
/// issued. Stored as a set, so new policies add a variant rather than a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RequiredAction {
    /// Replace the password.
    ChangePassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid required action")]
pub struct ParseRequiredActionError;

impl RequiredAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangePassword => "change_password",
        }
    }
}

impl fmt::Display for RequiredAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RequiredAction {
    type Err = ParseRequiredActionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "change_password" => Ok(Self::ChangePassword),
            _ => Err(ParseRequiredActionError),
        }
    }
}

/// The actions an account must complete at its next sign-in.
pub type RequiredActions = BTreeSet<RequiredAction>;

/// Account-wide ordering preference. It never changes which factors are required.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum MfaMethod {
    #[default]
    Passkey,
    Otp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid MFA method")]
pub struct ParseMfaMethodError;

impl MfaMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Otp => "otp",
        }
    }
}

impl fmt::Display for MfaMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for MfaMethod {
    type Err = ParseMfaMethodError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "passkey" => Ok(Self::Passkey),
            "otp" => Ok(Self::Otp),
            _ => Err(ParseMfaMethodError),
        }
    }
}

/// When the account's outstanding invitation was sent and until when its
/// link works. An expired invitation stays listed until it is sent again or
/// the account gets a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserInvitationStatus {
    pub sent_at: Timestamp,
    pub expires_at: Timestamp,
    /// Where the latest invitation email stands.
    pub delivery: EmailDeliveryReport,
}

/// A new invitation link, ready to store with the account.
#[derive(Debug, Clone)]
pub struct InvitationIssue {
    /// SHA-256 of the link token, base64url.
    pub token_digest: String,
    /// The invitation email, queued with the link.
    pub email: OutboundEmail,
    /// The normalized address the email goes to. The link is stored only
    /// while the account still has this address.
    pub recipient_normalized: String,
    pub sent_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserTheme {
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid user theme")]
pub struct ParseUserThemeError;

impl UserTheme {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

impl fmt::Display for UserTheme {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for UserTheme {
    type Err = ParseUserThemeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            _ => Err(ParseUserThemeError),
        }
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub oid: UserOid,
    /// UUID optimistic-lock and authorization change marker for the whole user.
    pub version: Uuid,
    pub email: String,
    pub email_normalized: String,
    pub name: String,
    pub name_normalized: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub middle_name: Option<String>,
    pub nickname: Option<String>,
    pub profile: Option<String>,
    pub picture: Option<String>,
    pub website: Option<String>,
    pub gender: Option<String>,
    pub birthdate: Option<String>,
    pub zoneinfo: Option<String>,
    pub locale: Option<String>,
    pub theme: Option<UserTheme>,
    pub preferred_mfa_method: MfaMethod,
    pub email_verified: bool,
    pub phone_number: Option<String>,
    pub phone_number_verified: Option<bool>,
    pub address_formatted: Option<String>,
    pub address_street_address: Option<String>,
    pub address_locality: Option<String>,
    pub address_region: Option<String>,
    pub address_postal_code: Option<String>,
    pub address_country: Option<String>,
    pub failed_attempts: i32,
    pub enabled: bool,
    pub locked: bool,
    pub locked_until: Option<Timestamp>,
    /// What the next sign-in must complete before a session is issued.
    pub required_actions: RequiredActions,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl User {
    /// Whether an administrator permanently locked this account (`locked = true`
    /// with no automatic expiration timestamp).
    #[must_use]
    pub fn is_permanently_locked(&self) -> bool {
        self.locked && self.locked_until.is_none()
    }

    /// Whether the account is currently blocked from authenticating or using
    /// existing credentials at `now`: true for permanent locks and for active
    /// temporary brute-force lockouts where `locked_until > now`.
    #[must_use]
    pub fn is_effectively_locked(&self, now: Timestamp) -> bool {
        self.locked && self.locked_until.is_none_or(|until| until > now)
    }
}

#[cfg(test)]
mod tests {
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::{MfaMethod, RequiredActions, User, UserOid};

    fn sample_user(locked: bool, locked_until: Option<Timestamp>) -> User {
        let now = Timestamp::now();
        User {
            oid: UserOid::generate(),
            version: Uuid::new_v4(),
            email: "user@example.com".to_owned(),
            email_normalized: "user@example.com".to_owned(),
            name: "user".to_owned(),
            name_normalized: "user".to_owned(),
            given_name: None,
            family_name: None,
            middle_name: None,
            nickname: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zoneinfo: None,
            locale: None,
            theme: None,
            preferred_mfa_method: MfaMethod::default(),
            email_verified: true,
            phone_number: None,
            phone_number_verified: None,
            address_formatted: None,
            address_street_address: None,
            address_locality: None,
            address_region: None,
            address_postal_code: None,
            address_country: None,
            failed_attempts: 0,
            enabled: true,
            locked,
            locked_until,
            required_actions: RequiredActions::new(),
            created_at: now,
            updated_at: None,
        }
    }

    #[test]
    fn permanent_and_effective_lockout_distinguish_expired_temporary_locks() {
        let now = Timestamp::now();

        let unlocked = sample_user(false, None);
        assert!(!unlocked.is_permanently_locked());
        assert!(!unlocked.is_effectively_locked(now));

        let permanent = sample_user(true, None);
        assert!(permanent.is_permanently_locked());
        assert!(permanent.is_effectively_locked(now));

        let active_temporary = sample_user(true, Some(now + SignedDuration::from_mins(5)));
        assert!(!active_temporary.is_permanently_locked());
        assert!(active_temporary.is_effectively_locked(now));

        let expired_temporary = sample_user(true, Some(now - SignedDuration::from_secs(1)));
        assert!(!expired_temporary.is_permanently_locked());
        assert!(!expired_temporary.is_effectively_locked(now));

        let boundary = sample_user(true, Some(now));
        assert!(!boundary.is_permanently_locked());
        assert!(!boundary.is_effectively_locked(now));
    }
}
