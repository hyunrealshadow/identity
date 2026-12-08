use jiff::{SignedDuration, Timestamp};

use super::model::ClientOid;

/// The current Login runtime configuration: the OAuth client credential
/// generation that is active right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRuntimeConfig {
    pub client_oid: ClientOid,
    pub client_secret: String,
    pub generation: i64,
    pub secret_expires_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginRotationPolicy {
    pub credential_lifetime: SignedDuration,
    pub rotate_before_expiry: SignedDuration,
    pub retire_after: SignedDuration,
}

pub const BUILTIN_CLIENT_SECRET_LIFETIME: SignedDuration = SignedDuration::from_hours(24 * 90);

impl Default for LoginRotationPolicy {
    fn default() -> Self {
        Self {
            credential_lifetime: BUILTIN_CLIENT_SECRET_LIFETIME,
            rotate_before_expiry: SignedDuration::from_hours(24 * 30),
            retire_after: SignedDuration::from_hours(24),
        }
    }
}
