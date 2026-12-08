//! Device authorization state (RFC 8628).
//!
//! A device request is short lived: it carries the polling schedule, the
//! hashed device code, the user code a person types at the verification URI
//! and the outcome of the user's decision. Approving it creates a
//! [`DeviceAuthorizationData`] relation that outlives both the request and the
//! browser session used to approve it (ADR 0004).

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use strum::{AsRefStr, Display};

use super::model::{ClientAuthenticationMode, ClientAuthorizationOid};
use crate::{
    authentication::{AuthenticationContextClass, LoginOid},
    user::UserOid,
};

/// Characters used for user codes: upper-case consonants without vowels, so a
/// generated code cannot spell a word and stays unambiguous when typed.
pub const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Number of characters in a user code.
pub const USER_CODE_LENGTH: usize = 8;

/// Seconds added to the polling interval every time a client polls too early
/// (RFC 8628 §3.5).
pub const SLOW_DOWN_INCREMENT_SECONDS: i64 = 5;

/// Normalizes a user-typed code for lookup: upper-cased, with separators and
/// any character outside the code alphabet removed.
#[must_use]
pub fn normalize_user_code(input: &str) -> String {
    input
        .chars()
        .filter_map(|character| {
            let character = character.to_ascii_uppercase();
            (character.is_ascii() && USER_CODE_ALPHABET.contains(&(character as u8)))
                .then_some(character)
        })
        .collect()
}

/// Formats a normalized user code for display, grouped in fours:
/// `WDJBMJHT` becomes `WDJB-MJHT`.
#[must_use]
pub fn format_user_code(normalized: &str) -> String {
    normalized
        .as_bytes()
        .chunks(4)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// SHA-256 digest of a device code, base64url without padding.
///
/// Only the digest is persisted, so a database leak does not expose codes that
/// can still be redeemed.
#[must_use]
pub fn device_code_digest(device_code: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(device_code.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Display, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum DeviceRequestStatus {
    #[default]
    Pending,
    Approved,
    Denied,
    Consumed,
}

/// User approval recorded on a pending device request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationApproval {
    pub user_oid: UserOid,
    pub approved_scope: String,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
    pub device_authorization_oid: ClientAuthorizationOid,
}

/// Ephemeral device authorization request stored in `client_authorization`
/// under `type = "device_authorization_request"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationRequestData {
    pub scope: String,
    pub resources: Vec<String>,
    pub device_code_digest: String,
    pub user_code: String,
    pub claimed_login_oid: Option<LoginOid>,
    pub user_code_display: String,
    pub interval_seconds: i64,
    pub slow_down_seconds: i64,
    pub last_polled_at: Option<Timestamp>,
    pub status: DeviceRequestStatus,
    pub approval: Option<DeviceAuthorizationApproval>,
    pub denied_by_user_oid: Option<UserOid>,
    pub decided_at: Option<Timestamp>,
    pub device_authorization_oid: Option<ClientAuthorizationOid>,
    pub client_authentication_mode: Option<ClientAuthenticationMode>,
}

/// Durable grant relation stored in `client_authorization` under
/// `type = "device_authorization"` once a user approves a device request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationData {
    pub scope: String,
    pub resources: Vec<String>,
    pub user_oid: UserOid,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
    pub request_oid: ClientAuthorizationOid,
    pub approved_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceRequestTransitionError {
    #[error("device request is not pending")]
    NotPending,
    #[error("device request is not approved")]
    NotApproved,
}

impl DeviceAuthorizationRequestData {
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self.status, DeviceRequestStatus::Pending)
    }

    #[must_use]
    pub const fn is_approved(&self) -> bool {
        matches!(self.status, DeviceRequestStatus::Approved)
    }

    /// Records an approval. Only a pending request can be approved, so a
    /// decision that was already taken can never be overwritten.
    pub fn approve(
        &mut self,
        approval: DeviceAuthorizationApproval,
        decided_at: Timestamp,
    ) -> Result<(), DeviceRequestTransitionError> {
        if !self.is_pending() {
            return Err(DeviceRequestTransitionError::NotPending);
        }

        self.device_authorization_oid = Some(approval.device_authorization_oid);
        self.approval = Some(approval);
        self.status = DeviceRequestStatus::Approved;
        self.decided_at = Some(decided_at);
        Ok(())
    }

    /// Records a denial. Only a pending request can be denied.
    pub fn deny(
        &mut self,
        user_oid: UserOid,
        decided_at: Timestamp,
    ) -> Result<(), DeviceRequestTransitionError> {
        if !self.is_pending() {
            return Err(DeviceRequestTransitionError::NotPending);
        }

        self.denied_by_user_oid = Some(user_oid);
        self.status = DeviceRequestStatus::Denied;
        self.decided_at = Some(decided_at);
        Ok(())
    }

    /// Marks the request redeemed. Only an approved request can be consumed,
    /// so a device code can never be redeemed twice.
    pub fn consume(&mut self) -> Result<(), DeviceRequestTransitionError> {
        if !self.is_approved() {
            return Err(DeviceRequestTransitionError::NotApproved);
        }

        self.status = DeviceRequestStatus::Consumed;
        Ok(())
    }

    /// Effective polling interval: the advertised interval plus everything
    /// accumulated by too-frequent polling.
    #[must_use]
    pub fn effective_interval_seconds(&self) -> i64 {
        self.interval_seconds
            .saturating_add(self.slow_down_seconds)
            .max(0)
    }
}

/// Result of the atomic poll-schedule update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePollOutcome {
    /// The poll arrived after the effective interval and was recorded.
    Accepted,
    /// The poll arrived too early; the effective interval grew by
    /// [`SLOW_DOWN_INCREMENT_SECONDS`].
    TooFrequent,
    /// The request is gone or no longer pollable (decided, consumed, revoked
    /// or expired); the caller re-reads the row to report why.
    NotPollable,
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{
        DeviceAuthorizationApproval, DeviceAuthorizationRequestData, DeviceRequestStatus,
        DeviceRequestTransitionError, SLOW_DOWN_INCREMENT_SECONDS, device_code_digest,
        format_user_code, normalize_user_code,
    };
    use crate::{oauth_grant::ClientAuthorizationOid, user::UserOid};

    fn pending_request() -> DeviceAuthorizationRequestData {
        DeviceAuthorizationRequestData {
            scope: "openid offline_access".to_owned(),
            resources: Vec::new(),
            device_code_digest: device_code_digest("secret-device-code"),
            user_code: "BCDFGHJK".to_owned(),
            claimed_login_oid: None,
            user_code_display: "BCDF-GHJK".to_owned(),
            interval_seconds: 5,
            slow_down_seconds: 0,
            last_polled_at: None,
            status: DeviceRequestStatus::Pending,
            approval: None,
            denied_by_user_oid: None,
            decided_at: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
        }
    }

    fn sample_approval() -> DeviceAuthorizationApproval {
        DeviceAuthorizationApproval {
            user_oid: UserOid::generate(),
            approved_scope: "openid".to_owned(),
            auth_time: Some(1_700_000_000),
            acr: None,
            amr: vec!["pwd".to_owned()],
            device_authorization_oid: ClientAuthorizationOid::generate(),
        }
    }

    #[test]
    fn user_codes_normalize_and_display() {
        let normalized = normalize_user_code(" bcd-fgh jkaeiou01 ");
        assert_eq!(normalized, "BCDFGHJK");
        assert_eq!(format_user_code(&normalized), "BCDF-GHJK");
    }

    #[test]
    fn device_code_digest_is_stable_and_hides_the_code() {
        let first = device_code_digest("device-secret");
        let second = device_code_digest("device-secret");
        assert_eq!(first, second);
        assert!(!first.contains("device-secret"));
    }

    #[test]
    fn approved_request_cannot_be_approved_or_denied_again() {
        let mut request = pending_request();
        let now = Timestamp::now();
        request.approve(sample_approval(), now).unwrap();

        assert_eq!(
            request.approve(sample_approval(), now),
            Err(DeviceRequestTransitionError::NotPending)
        );
        assert_eq!(
            request.deny(UserOid::generate(), now),
            Err(DeviceRequestTransitionError::NotPending)
        );
    }

    #[test]
    fn denied_request_cannot_be_approved() {
        let mut request = pending_request();
        let now = Timestamp::now();
        request.deny(UserOid::generate(), now).unwrap();

        assert_eq!(
            request.approve(sample_approval(), now),
            Err(DeviceRequestTransitionError::NotPending)
        );
    }

    #[test]
    fn only_approved_requests_can_be_consumed() {
        let mut request = pending_request();
        assert_eq!(
            request.consume(),
            Err(DeviceRequestTransitionError::NotApproved)
        );

        request
            .approve(sample_approval(), Timestamp::now())
            .unwrap();
        request.consume().unwrap();
        assert_eq!(
            request.consume(),
            Err(DeviceRequestTransitionError::NotApproved)
        );
    }

    #[test]
    fn effective_interval_grows_with_slow_downs() {
        let mut request = pending_request();
        assert_eq!(request.effective_interval_seconds(), 5);
        request.slow_down_seconds += SLOW_DOWN_INCREMENT_SECONDS;
        assert_eq!(request.effective_interval_seconds(), 10);
    }
}
