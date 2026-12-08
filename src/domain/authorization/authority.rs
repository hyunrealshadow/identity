//! Whole-user effective management authority.
//!
//! Management permissions now come from the same role/permission relations as
//! business permissions. A user's authority is the union of every active direct
//! role binding and every active group membership/group-role path. Display
//! names, built-in role flags and built-in group membership are never
//! consulted: only the exact trusted permission identities are.

use std::{
    collections::BTreeSet,
    fmt::{Debug as FmtDebug, Display, Formatter, Result as FmtResult},
};

use uuid::Uuid;

use crate::{
    authorization::{
        actor::ActorContext,
        builtin::built_in_permission_oid,
        catalog::{HumanAuthenticationRequirement, ManagementScope},
    },
    client::model::ClientOid,
    user::UserOid,
};

/// Immutable request authority accepted by every management write.
///
/// It carries the authenticated actor, the management scopes of the access
/// token and the issuing client. None of it is treated as proof: the repository
/// re-locks the live client and re-loads the actor's current permissions and
/// the client's current scope ceiling before any write.
#[derive(Debug, Clone)]
pub struct ManagementAuthority {
    pub actor: ActorContext,
    pub token_scopes: BTreeSet<ManagementScope>,
    pub client_oid: ClientOid,
}

impl ManagementAuthority {
    #[must_use]
    pub fn new(
        actor: ActorContext,
        token_scopes: BTreeSet<ManagementScope>,
        client_oid: ClientOid,
    ) -> Self {
        Self {
            actor,
            token_scopes,
            client_oid,
        }
    }
}

#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManagementAuthorizationError {
    #[error("a user or client principal is required")]
    MissingPrincipal,
    #[error("the token does not carry the required management scope: {required}")]
    InsufficientScope { required: ManagementScope },
    #[error("no current management grant authorizes this actor")]
    NoCurrentGrant,
    #[error(
        "the management scope is human-only and cannot be used by a machine principal: {scope}"
    )]
    HumanOnlyCapability { scope: ManagementScope },
    #[error("the user does not have the required management permission: {permission}")]
    PermissionNotAuthorized { permission: ManagementScope },
    #[error("this management scope requires AAL2 human authentication")]
    AuthenticationRequired {
        required: HumanAuthenticationRequirement,
    },
    #[error("this management scope requires recent AAL2 human authentication")]
    RecentAuthenticationRequired,
    #[error("the target is not permitted for this actor or scope")]
    TargetForbidden,
    #[error("the target describing an owner is invalid for this target kind")]
    InvalidTarget,
    #[error("the token contains an unknown reserved management scope: {scope}")]
    InvalidTokenScope { scope: String },
    #[error("the management authority record is internally inconsistent")]
    InconsistentAuthority,
    #[error("the token scope could not be authorized")]
    TokenScopeNotAuthorized,
}

impl FmtDebug for ManagementAuthorizationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(self, formatter)
    }
}

/// Effective management permissions of one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPermissionAuthority {
    pub user_oid: UserOid,
    pub permissions: BTreeSet<ManagementScope>,
}

impl UserPermissionAuthority {
    #[must_use]
    pub fn new(user_oid: UserOid, permissions: impl IntoIterator<Item = ManagementScope>) -> Self {
        Self {
            user_oid,
            permissions: permissions.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn authorizes(&self, scope: ManagementScope) -> bool {
        self.permissions.contains(&scope)
    }

    #[must_use]
    pub fn has_full_management_permissions(&self) -> bool {
        self.permissions == full_management_permissions()
    }
}

/// Live machine authority for the first-party API resource.
///
/// This is not a grant table and not a client-management switch. `permissions`
/// is exactly the set of trusted management scopes present in the client's live
/// `client_scope` rows for the GraphQL resource. A token is limited to this set
/// whenever it is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientScopeAuthority {
    pub client_oid: ClientOid,
    pub permissions: BTreeSet<ManagementScope>,
}

impl ClientScopeAuthority {
    #[must_use]
    pub fn new(
        client_oid: ClientOid,
        permissions: impl IntoIterator<Item = ManagementScope>,
    ) -> Self {
        Self {
            client_oid,
            permissions: permissions.into_iter().collect(),
        }
    }

    #[must_use]
    pub fn authorizes(&self, scope: ManagementScope) -> bool {
        self.permissions.contains(&scope)
    }
}

/// The complete trusted current management permission set.
///
/// Recovery protection requires this exact set. It is derived from the compiled
/// catalog, never from database rows, role names or "future permission"
/// wildcards.
#[must_use]
pub fn full_management_permissions() -> BTreeSet<ManagementScope> {
    ManagementScope::ALL.into_iter().collect()
}

/// Trusted deterministic permission identity for a management scope.
///
/// A database `built_in` boolean or a matching display name never creates this
/// identity by itself.
#[must_use]
pub fn trusted_built_in_permission_oid(scope: ManagementScope) -> Uuid {
    built_in_permission_oid(scope).as_uuid()
}

/// Exact trusted management permission identity check.
///
/// This mirrors the runtime authority loader's validation. Callers must still
/// check the enabled flag, the resource URI and the role/group lifecycle.
#[must_use]
pub fn is_trusted_management_permission(
    scope: ManagementScope,
    permission_oid: Uuid,
    permission_code: &str,
) -> bool {
    permission_code == scope.name() && permission_oid == trusted_built_in_permission_oid(scope)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{
        UserPermissionAuthority, full_management_permissions, is_trusted_management_permission,
        trusted_built_in_permission_oid,
    };
    use crate::{authorization::catalog::ManagementScope, user::UserOid};

    #[test]
    fn trusted_permission_oid_is_deterministic_and_versioned() {
        let first = trusted_built_in_permission_oid(ManagementScope::UsersRead);
        let second = trusted_built_in_permission_oid(ManagementScope::UsersRead);
        assert_eq!(first, second);
        assert_eq!(first.get_version_num(), 8);
        let bytes = first.as_bytes();
        assert_eq!(bytes[8] & 0xc0, 0x80);
        assert_ne!(
            first,
            trusted_built_in_permission_oid(ManagementScope::SessionsRead)
        );
    }

    #[test]
    fn a_key_or_oid_alone_does_not_create_a_trusted_permission() {
        let oid = trusted_built_in_permission_oid(ManagementScope::UsersRead);
        assert!(is_trusted_management_permission(
            ManagementScope::UsersRead,
            oid,
            "management.user.read"
        ));
        assert!(!is_trusted_management_permission(
            ManagementScope::UsersRead,
            Uuid::new_v4(),
            "management.user.read"
        ));
        assert!(!is_trusted_management_permission(
            ManagementScope::UsersRead,
            oid,
            "management.user.write"
        ));
    }

    #[test]
    fn full_set_has_every_catalog_scope_and_exact_equality_controls_recovery() {
        let user = UserOid::generate();
        let all = full_management_permissions();
        assert_eq!(all.len(), ManagementScope::ALL.len());
        assert!(
            UserPermissionAuthority::new(user, all.iter().copied())
                .has_full_management_permissions()
        );
        let mut subset = all;
        subset.remove(&ManagementScope::SettingsWrite);
        assert!(!UserPermissionAuthority::new(user, subset).has_full_management_permissions());
    }
}
