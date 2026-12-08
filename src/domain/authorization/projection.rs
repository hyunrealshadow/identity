//! Cross-aggregate authorization graph projections and live RBAC state.
//!
//! A user's scopes are always projected from current authoritative state.
//! A credential never records the authority it was issued under; its own
//! scope and the client's ceiling only narrow that projection.

use std::collections::BTreeSet;

use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    authorization::{
        ids::{GroupMembershipOid, GroupOid, GroupRoleOid, ResourceOid, RoleOid, ScopeOid},
        metadata::LocalizedText,
        role::{
            EffectiveGroupSource, EffectivePermission, EffectivePermissionError,
            EffectivePermissionSource, EffectivePermissionSources, GroupRolePath,
            ResourcePermission, Role, RolePermission, UserRole, UserRoleOrder,
            project_effective_permissions,
        },
    },
    pagination::{Page, PageWindow, VersionedPage},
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

/// Where a user's role or permission comes from.
///
/// `Direct` is an active user-role assignment. `Group` is an active membership
/// in an enabled group that holds an active group-role binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationSource {
    Direct,
    Group,
}

impl AuthorizationSource {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::Group => 1,
        }
    }
}

/// A role a user holds through one group: the membership and the group-role
/// binding that are both active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedUserRole {
    pub user_oid: UserOid,
    pub role_oid: RoleOid,
    pub group_oid: GroupOid,
    pub membership_oid: GroupMembershipOid,
    pub group_role_oid: GroupRoleOid,
    /// When the user obtained the role: the later of joining the group and
    /// the group receiving the role.
    pub created_at: Timestamp,
}

/// One row of a user's role list: a direct assignment (active or revoked
/// history) or a role currently inherited through a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserRoleGrant {
    Direct(UserRole),
    Group(InheritedUserRole),
}

impl UserRoleGrant {
    #[must_use]
    pub const fn role_oid(&self) -> RoleOid {
        match self {
            Self::Direct(record) => record.role_oid,
            Self::Group(record) => record.role_oid,
        }
    }
}

/// A single user's roles. Direct rows follow `enabled`; inherited rows are
/// always active and are omitted when `enabled` is `Some(false)`. Ordered by
/// grant time with the binding OID as the tie-breaker.
#[derive(Debug, Clone)]
pub struct UserRoleGrantQuery {
    pub user_oid: UserOid,
    pub source: Option<AuthorizationSource>,
    pub enabled: Option<bool>,
    pub order: UserRoleOrder,
    pub window: PageWindow,
}

pub type UserRoleGrantPageData = VersionedPage<Page<UserRoleGrant>, Uuid>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EffectivePermissionOrder {
    #[default]
    CodeAsc,
    CodeDesc,
}

impl EffectivePermissionOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CodeAsc => 0,
            Self::CodeDesc => 1,
        }
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::CodeAsc),
            1 => Some(Self::CodeDesc),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CodeDesc)
    }
}

#[derive(Debug, Clone)]
pub struct EffectivePermissionQuery {
    pub user_oid: UserOid,
    pub resource_oid: ResourceOid,
    /// `None` keeps every source; otherwise only permissions reachable
    /// through that source are listed.
    pub source: Option<AuthorizationSource>,
    pub order: EffectivePermissionOrder,
    pub window: PageWindow,
}

pub type EffectivePermissionPageData = VersionedPage<Page<EffectivePermission>, Uuid>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountRoleGrant {
    Direct {
        role_oid: RoleOid,
        granted_at: Timestamp,
    },
    Group {
        role_oid: RoleOid,
        group_oid: GroupOid,
        granted_at: Timestamp,
    },
}

impl AccountRoleGrant {
    #[must_use]
    pub const fn role_oid(&self) -> RoleOid {
        match self {
            Self::Direct { role_oid, .. } | Self::Group { role_oid, .. } => *role_oid,
        }
    }

    #[must_use]
    pub const fn group_oid(&self) -> Option<GroupOid> {
        match self {
            Self::Direct { .. } => None,
            Self::Group { group_oid, .. } => Some(*group_oid),
        }
    }

    #[must_use]
    pub const fn granted_at(&self) -> Timestamp {
        match self {
            Self::Direct { granted_at, .. } | Self::Group { granted_at, .. } => *granted_at,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AccountRoleQuery {
    pub user_oid: UserOid,
    pub source: Option<AuthorizationSource>,
    pub order: UserRoleOrder,
    pub window: PageWindow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPermission {
    pub permission_oid: ScopeOid,
    pub resource_oid: ResourceOid,
    pub resource_uri: String,
    pub resource_name: String,
    pub code: String,
    pub scope: String,
    pub name: String,
    pub names: Vec<LocalizedText>,
    pub description: String,
    pub descriptions: Vec<LocalizedText>,
    pub built_in: bool,
    pub sources: Vec<EffectivePermissionSource>,
    pub group_sources: Vec<EffectiveGroupSource>,
}

#[derive(Debug, Clone)]
pub struct AccountPermissionQuery {
    pub user_oid: UserOid,
    pub resource_oid: Option<ResourceOid>,
    pub source: Option<AuthorizationSource>,
    pub order: EffectivePermissionOrder,
    pub window: PageWindow,
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{RbacAuthorizationState, RbacResourceState, effective_permissions};
    use crate::{
        authorization::{
            ids::{
                GroupMembershipOid, GroupOid, GroupRoleOid, ResourceOid, RoleOid,
                RolePermissionOid, ScopeOid, UserRoleOid,
            },
            role::{GroupRolePath, ResourcePermission, Role, RolePermission, UserRole},
        },
        user::UserOid,
    };

    fn at() -> Timestamp {
        Timestamp::from_second(1_000).unwrap()
    }

    #[test]
    fn resource_projection_merges_direct_and_group_sources_without_synthesis() {
        let user = UserOid::generate();
        let resource_oid = ResourceOid::generate();
        let permission = ResourcePermission::new(
            ScopeOid::generate(),
            resource_oid,
            "orders.read",
            None,
            at(),
        )
        .unwrap();
        let direct_role = Role::new(RoleOid::generate(), "Orders Direct", "", at()).unwrap();
        let group_role = Role::new(RoleOid::generate(), "Orders Group", "", at()).unwrap();
        let direct_binding = UserRole::new(
            UserRoleOid::generate(),
            user,
            direct_role.oid,
            None,
            "direct",
            at(),
        )
        .unwrap();
        let state = RbacAuthorizationState {
            resource: RbacResourceState {
                resource_oid,
                resource_uri: "https://orders.example".to_owned(),
                enabled: true,
                accepted_scopes: vec!["orders.read".to_owned()],
                permissions: vec![permission.clone()],
            },
            user_oid: user,
            user_enabled: true,
            user_locked: false,
            bindings: vec![direct_binding],
            group_paths: vec![GroupRolePath {
                membership_oid: GroupMembershipOid::generate(),
                group_oid: GroupOid::generate(),
                group_role_oid: GroupRoleOid::generate(),
                role_oid: group_role.oid,
            }],
            roles: vec![direct_role.clone(), group_role.clone()],
            memberships: vec![
                RolePermission {
                    oid: RolePermissionOid::generate(),
                    role_oid: direct_role.oid,
                    permission_oid: permission.oid,
                    created_at: at(),
                },
                RolePermission {
                    oid: RolePermissionOid::generate(),
                    role_oid: group_role.oid,
                    permission_oid: permission.oid,
                    created_at: at(),
                },
            ],
        };

        let effective = effective_permissions(&state).unwrap();
        assert_eq!(effective.len(), 1);
        assert_eq!(effective[0].sources.len(), 1);
        assert_eq!(effective[0].group_sources.len(), 1);
    }
}
