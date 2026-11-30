//! Business RBAC token authorization.
//!
//! A user's business scopes are always projected from current authoritative
//! state. A credential never records the authority it was issued under; its own
//! scope and the client's ceiling only narrow that projection.

use std::{collections::BTreeSet, error::Error as StdError};

use crate::{
    rbac::{
        ids::ResourceOid,
        model::{
            EffectivePermission, EffectivePermissionError, EffectivePermissionSources,
            GroupRolePath, ResourcePermission, Role, RolePermission, UserRole,
            project_effective_permissions,
        },
    },
    user::UserOid,
};

/// Current authoritative state for one API resource.
///
/// `accepted_scopes` is a read-only projection of the resource-owned canonical
/// scope rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbacResourceState {
    pub resource_oid: ResourceOid,
    pub resource_uri: String,
    pub enabled: bool,
    pub accepted_scopes: Vec<String>,
    pub permissions: Vec<ResourcePermission>,
}

impl RbacResourceState {
    #[must_use]
    pub fn enabled_permission_for_scope(&self, scope: &str) -> Option<&ResourcePermission> {
        self.permissions
            .iter()
            .find(|permission| permission.enabled && permission.scope == scope)
    }
}

/// Current authoritative RBAC facts for one user and one resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbacAuthorizationState {
    pub resource: RbacResourceState,
    pub user_oid: UserOid,
    pub user_enabled: bool,
    pub user_locked: bool,
    /// The user's active direct bindings. Group authority is never rewritten
    /// into this list.
    pub bindings: Vec<UserRole>,
    /// Active group paths (`GroupMembership` + `GroupRole`) for the same
    /// user. They keep their own provenance and are not synthetic bindings.
    pub group_paths: Vec<GroupRolePath>,
    pub roles: Vec<Role>,
    /// Memberships that point at permissions of [`Self::resource`].
    pub memberships: Vec<RolePermission>,
}

/// Effective business permissions with their explaining sources: the union of
/// currently active bindings and group paths, enabled roles and enabled
/// permissions.
pub fn effective_permissions(
    state: &RbacAuthorizationState,
) -> Result<Vec<EffectivePermission>, EffectivePermissionError> {
    project_effective_permissions(EffectivePermissionSources {
        user_oid: state.user_oid,
        requested_resource: state.resource.resource_oid,
        bindings: &state.bindings,
        group_paths: &state.group_paths,
        roles: &state.roles,
        memberships: &state.memberships,
        permissions: &state.resource.permissions,
    })
}

/// Effective business scope names for the target resource.
pub fn effective_scope_names(
    state: &RbacAuthorizationState,
) -> Result<BTreeSet<String>, EffectivePermissionError> {
    Ok(effective_permissions(state)?
        .into_iter()
        .map(|permission| permission.scope)
        .collect())
}

#[derive(Debug, thiserror::Error)]
pub enum RbacAuthorizationError {
    #[error("business RBAC storage failure")]
    Storage(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("business resource was not found")]
    ResourceNotFound,
    #[error("business resource state is corrupt")]
    CorruptRecord,
    #[error("business user was not found")]
    UserNotFound,
}

/// Authoritative RBAC reads for token issuance and online validation.
///
/// Implementations must perform every read for one call inside one consistent
/// read transaction.
#[async_trait::async_trait]
pub trait RbacAuthorizationRepository: Send + Sync {
    async fn resource_state(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, RbacAuthorizationError>;

    async fn authorization_state(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, RbacAuthorizationError>;
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::{RbacAuthorizationState, RbacResourceState, effective_scope_names};
    use crate::{
        rbac::{
            ids::{ResourceOid, ResourcePermissionOid, RoleOid, RolePermissionOid, UserRoleOid},
            model::{ResourcePermission, Role, RolePermission, UserRole},
        },
        user::UserOid,
    };

    fn at() -> chrono::DateTime<Utc> {
        Utc.timestamp_opt(1_000, 0).single().unwrap()
    }

    fn state() -> RbacAuthorizationState {
        let user = UserOid(Uuid::new_v4());
        let resource_oid = ResourceOid::new();
        let permission = ResourcePermission::new(
            ResourcePermissionOid::new(),
            resource_oid,
            "orders.read",
            None,
            at(),
        )
        .unwrap();
        let role = Role::new(RoleOid::new(), "Orders", "", at()).unwrap();
        RbacAuthorizationState {
            resource: RbacResourceState {
                resource_oid,
                resource_uri: "https://api.example.test".to_owned(),
                enabled: true,
                accepted_scopes: vec!["orders.read".to_owned()],
                permissions: vec![permission.clone()],
            },
            user_oid: user,
            user_enabled: true,
            user_locked: false,
            bindings: vec![
                UserRole::new(UserRoleOid::new(), user, role.oid, None, "grant", at()).unwrap(),
            ],
            group_paths: Vec::new(),
            memberships: vec![RolePermission {
                oid: RolePermissionOid::new(),
                role_oid: role.oid,
                permission_oid: permission.oid,
                created_at: at(),
            }],
            roles: vec![role],
        }
    }

    #[test]
    fn effective_scopes_follow_the_current_bindings_and_roles() {
        let mut current = state();
        assert_eq!(
            effective_scope_names(&current).unwrap(),
            ["orders.read".to_owned()].into_iter().collect()
        );

        current.roles[0].set_enabled(false, at()).unwrap();
        assert!(effective_scope_names(&current).unwrap().is_empty());
        current.roles[0].set_enabled(true, at()).unwrap();
        assert_eq!(effective_scope_names(&current).unwrap().len(), 1);

        current.bindings[0].revoke(at()).unwrap();
        assert!(effective_scope_names(&current).unwrap().is_empty());
        // Granting the role again restores the permission at once.
        let regranted = UserRole::new(
            UserRoleOid::new(),
            current.user_oid,
            current.roles[0].oid,
            None,
            "regrant",
            at(),
        )
        .unwrap();
        current.bindings.push(regranted);
        assert_eq!(effective_scope_names(&current).unwrap().len(), 1);
    }
}
