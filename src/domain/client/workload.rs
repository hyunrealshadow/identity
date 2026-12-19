use std::fmt;

use jiff::{SignedDuration, Timestamp};

use super::{credential::ClientCredentialOid, model::ClientOid};
use crate::secret::{HoldsSecret, SecretPurpose};

/// The current Login runtime configuration: the OAuth client credential
/// generation that is active right now, holding its secret as `S`. The
/// secret is stored for `credential_oid`.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginRuntimeConfig<S = String> {
    pub client_oid: ClientOid,
    pub credential_oid: ClientCredentialOid,
    pub client_secret: S,
    pub generation: i64,
    pub secret_expires_at: Timestamp,
}

impl<S> HoldsSecret<S> for LoginRuntimeConfig<S> {
    type Holding<T> = LoginRuntimeConfig<T>;

    fn try_map_secrets<T, E>(
        self,
        mut map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<LoginRuntimeConfig<T>, E> {
        Ok(LoginRuntimeConfig {
            client_oid: self.client_oid,
            credential_oid: self.credential_oid,
            client_secret: map(SecretPurpose::ClientSecret, self.client_secret)?,
            generation: self.generation,
            secret_expires_at: self.secret_expires_at,
        })
    }
}

impl<S> fmt::Debug for LoginRuntimeConfig<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRuntimeConfig")
            .field("client_oid", &self.client_oid)
            .field("credential_oid", &self.credential_oid)
            .field("client_secret", &"[REDACTED]")
            .field("generation", &self.generation)
            .field("secret_expires_at", &self.secret_expires_at)
            .finish()
    }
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
