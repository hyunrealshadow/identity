//! Stable identities and opaque UUID values for management authorization.
//!
//! Display names, role names, array positions and user/client supplied strings
//! are never identities. Grant records own stable OIDs and independent UUID
//! optimistic locks.

use std::fmt;

use uuid::Uuid;

/// Optimistic-lock token of an authorization record: compared for equality and
/// replaced on change, never a counter and never proof of authority.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct AuthorizationVersion(pub Uuid);

impl AuthorizationVersion {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Fresh record optimistic lock. Equivalent to [`Self::new`].
    #[must_use]
    pub fn fresh() -> Self {
        Self::new()
    }

    #[must_use]
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for AuthorizationVersion {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for AuthorizationVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl From<Uuid> for AuthorizationVersion {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl From<AuthorizationVersion> for Uuid {
    fn from(value: AuthorizationVersion) -> Self {
        value.0
    }
}
