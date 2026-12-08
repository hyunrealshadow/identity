//! Stable identities and opaque UUID values for authorization.
//!
//! Display names, role names, array positions and user/client supplied strings
//! are never identities. Grant records own stable OIDs and independent UUID
//! optimistic locks.

use std::fmt;

use uuid::Uuid;

use crate::global_id::{GlobalId, kind};

pub type ResourceOid = GlobalId<kind::Resource>;
pub type ScopeOid = GlobalId<kind::Scope>;
pub type RoleOid = GlobalId<kind::Role>;
pub type RolePermissionOid = GlobalId<kind::RolePermission>;
pub type UserRoleOid = GlobalId<kind::UserRole>;
pub type GroupOid = GlobalId<kind::Group>;
pub type GroupMembershipOid = GlobalId<kind::GroupMembership>;
pub type GroupRoleOid = GlobalId<kind::GroupRole>;

/// Optimistic-lock token of an authorization record: compared for equality and
/// replaced on change, never a counter and never proof of authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
