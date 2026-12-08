//! Unified RBAC management.
//!
//! The public surface is re-exported here so GraphQL adapters can use
//! `identity_application::rbac::{...}` without depending on the internal file
//! layout. `Scope` is the single catalog; a business permission is its
//! resource-owned projection. Roles, groups and bindings stay separate from
//! instance management permissions.

use std::collections::BTreeSet;

pub mod client;
pub mod group;
pub mod resource;
pub mod role;
pub mod scope;
pub mod service;
pub mod service_group;
pub mod user_role;

pub use client::{
    ClientScope, ClientScopeAssignment, ClientScopePage, ClientScopePageItem,
    ClientScopePageRequest, ClientScopeSetResult, SetClientScopesCommand,
};
pub use group::{
    AccountGroup, AccountGroupPage, AccountGroupPageItem, AccountGroupPageRequest,
    AddGroupMemberCommand, CreateGroupCommand, DeleteGroupCommand, DeleteGroupResult, Group,
    GroupFilter, GroupMembership, GroupMembershipFilter, GroupMembershipMutationResult,
    GroupMembershipOrder, GroupMembershipPage, GroupMembershipPageItem, GroupMembershipPageRequest,
    GroupOrder, GroupPage, GroupPageItem, GroupPageRequest, GroupRole, GroupRoleFilter,
    GroupRoleMutationResult, GroupRoleOrder, GroupRolePage, GroupRolePageItem,
    GroupRolePageRequest, GroupStateCommand, MAX_GROUP_MEMBERSHIPS, MAX_GROUP_ROLES,
    RemoveGroupMemberCommand, SetGroupRolesCommand, UpdateGroupCommand,
};
pub use identity_domain::authorization::{
    AccountGroupQuery, AccountPermissionQuery, AccountRoleQuery, AddGroupMemberTransaction,
    AssignUserRolesTransaction, AuthorityQueryError, AuthorityQueryRepository,
    AuthorizationDuplicateKind, AuthorizationEntityKind, AuthorizationProtectedKind,
    AuthorizationRepositoryError, ClientScopeQuery, CreateGroupTransaction,
    CreateResourceTransaction, CreateRoleTransaction, CreateScopeTransaction,
    DeleteGroupTransaction, EffectivePermissionPageData, EffectivePermissionQuery, GroupEntityKind,
    GroupMembershipQuery, GroupQuery, GroupRepository, GroupRepositoryError, GroupRoleQuery,
    GroupStateTransaction, RemoveGroupMemberTransaction, ResourceQuery, ResourceRepository,
    ResourceStateTransaction, RevokeUserRolesTransaction, RoleQuery, RoleRepository,
    RoleStateTransaction, ScopeOid, ScopeQuery, ScopeStateTransaction, SetClientScopesTransaction,
    SetGroupRolesTransaction, SetRolePermissionsTransaction, SharedAuthorityQueryRepository,
    SharedGroupRepository, SharedResourceRepository, SharedRoleRepository, UpdateGroupTransaction,
    UpdateResourceTransaction, UpdateRoleTransaction, UpdateScopeTransaction,
    UserRoleGrantPageData, UserRoleGrantQuery, UserRolePageData, UserRoleQuery,
};
pub use resource::{
    ApiResource, CreateResourceCommand, ResourceFilter, ResourceOrder, ResourcePage,
    ResourcePageItem, ResourcePageRequest, ResourceStateCommand, UpdateResourceCommand,
};
pub use role::{
    CreateRoleCommand, Role, RoleFilter, RoleOrder, RolePage, RolePageItem, RolePageRequest,
    RoleStateCommand, SetRolePermissionsCommand, UpdateRoleCommand,
};
pub use scope::{
    CreateScopeCommand, Scope, ScopeFilter, ScopeOrder, ScopePage, ScopePageItem, ScopePageRequest,
    ScopeStateCommand, UpdateScopeCommand,
};
pub use service::RbacManagementService;
pub use service_group::GroupManagementService;
pub use user_role::{
    AccountPermission, AccountPermissionPage, AccountPermissionPageItem,
    AccountPermissionPageRequest, AccountRoleGrant, AccountRolePage, AccountRolePageItem,
    AccountRolePageRequest, AssignUserRolesCommand, AuthorizationSource, EffectiveGroupSource,
    EffectivePermission, EffectivePermissionOrder, EffectivePermissionPage,
    EffectivePermissionPageItem, EffectivePermissionPageRequest, EffectivePermissionSource,
    InheritedUserRole, RevokeUserRolesCommand, RoleUserPageRequest, UserRole, UserRoleGrant,
    UserRoleGrantPage, UserRoleGrantPageItem, UserRoleMutationResult, UserRoleOrder, UserRolePage,
    UserRolePageItem, UserRolePageRequest,
};

pub(crate) const MAX_QUERY_FILTER_LENGTH: usize = 255;
pub(crate) const MAX_ROLE_PERMISSIONS: usize = 1_000;
pub(crate) const MAX_USER_ROLES: usize = 100;
pub(crate) const MAX_BATCH_LOOKUPS: usize = 100;
pub(crate) const MAX_SCOPE_ASSIGNMENTS: usize = 1_000;

/// Deduplicate a page-bounded batch lookup and reject oversized input.
pub(crate) fn dedupe_batch_lookups<T: Ord>(
    oids: Vec<T>,
    too_many: impl FnOnce(usize) -> crate::error::AppError,
) -> Result<Vec<T>, crate::error::AppError> {
    let oids = oids.into_iter().collect::<BTreeSet<_>>();
    if oids.len() > MAX_BATCH_LOOKUPS {
        return Err(too_many(MAX_BATCH_LOOKUPS));
    }
    Ok(oids.into_iter().collect())
}
