//! Unified RBAC management.
//!
//! The public surface is re-exported here so GraphQL adapters can use
//! `identity_application::rbac::{...}` without depending on the internal file
//! layout. `Scope` is the single catalog; a business permission is its
//! resource-owned projection. Roles, groups and bindings stay separate from
//! instance management permissions.

pub mod client;
pub mod group;
pub mod group_repository;
pub mod model;
pub mod repository;
pub mod resource;
pub mod role;
pub mod scope;
pub mod service;
pub mod service_group;
pub mod user_role;

pub use client::{
    ClientScopeAssignment, ClientScopePage, ClientScopePageItem, ClientScopePageRequest,
    ClientScopeRecord, ClientScopeSetResult, SetClientScopesCommand,
};
pub use group::{
    AccountGroupPage, AccountGroupPageItem, AccountGroupPageRequest, AccountGroupRecord,
    AddGroupMemberCommand, CreateGroupCommand, DeleteGroupCommand, DeleteGroupResult, GroupFilter,
    GroupMembershipFilter, GroupMembershipMutationResult, GroupMembershipOrder,
    GroupMembershipPage, GroupMembershipPageItem, GroupMembershipPageRequest,
    GroupMembershipRecord, GroupOrder, GroupPage, GroupPageItem, GroupPageRequest, GroupRecord,
    GroupRoleFilter, GroupRoleMutationResult, GroupRoleOrder, GroupRolePage, GroupRolePageItem,
    GroupRolePageRequest, GroupRoleRecord, GroupStateCommand, MAX_GROUP_MEMBERSHIPS,
    MAX_GROUP_ROLES, RemoveGroupMemberCommand, SetGroupRolesCommand, UpdateGroupCommand,
};
pub use group_repository::{
    AccountGroupQuery, AddGroupMemberTransaction, CreateGroupTransaction, DeleteGroupTransaction,
    GroupEntityKind, GroupManagementRepository, GroupManagementRepositoryError,
    GroupMembershipQuery, GroupQuery, GroupRoleQuery, GroupStateTransaction,
    RemoveGroupMemberTransaction, SetGroupRolesTransaction, SharedGroupManagementRepository,
    UpdateGroupTransaction,
};
pub use model::{RbacManagementAuthority, ScopeDescription, ScopeOid};
pub use repository::{
    AccountPermissionQuery, AccountRoleQuery, AssignUserRolesTransaction, ClientScopeQuery,
    CreateResourceTransaction, CreateRoleTransaction, CreateScopeTransaction,
    EffectivePermissionPageData, EffectivePermissionQuery, RbacDuplicateKind, RbacEntityKind,
    RbacManagementRepository, RbacManagementRepositoryError, RbacProtectedKind, ResourceQuery,
    ResourceStateTransaction, RevokeUserRolesTransaction, RoleQuery, RoleStateTransaction,
    ScopeQuery, ScopeStateTransaction, SetClientScopesTransaction, SetRolePermissionsTransaction,
    SharedRbacManagementRepository, UpdateResourceTransaction, UpdateRoleTransaction,
    UpdateScopeTransaction, UserRoleGrantPageData, UserRoleGrantQuery, UserRolePageData,
    UserRoleQuery,
};
pub use resource::{
    ApiResourceRecord, CreateResourceCommand, ResourceFilter, ResourceOrder, ResourcePage,
    ResourcePageItem, ResourcePageRequest, ResourceStateCommand, UpdateResourceCommand,
};
pub use role::{
    CreateRoleCommand, RoleFilter, RoleOrder, RolePage, RolePageItem, RolePageRequest, RoleRecord,
    RoleStateCommand, SetRolePermissionsCommand, UpdateRoleCommand,
};
pub use scope::{
    CreateScopeCommand, ScopeFilter, ScopeOrder, ScopePage, ScopePageItem, ScopePageRequest,
    ScopeRecord, ScopeStateCommand, UpdateScopeCommand,
};
pub use service::RbacManagementService;
pub use service_group::GroupManagementService;
pub use user_role::{
    AccountPermissionPage, AccountPermissionPageItem, AccountPermissionPageRequest,
    AccountPermissionRecord, AccountRoleGrant, AccountRolePage, AccountRolePageItem,
    AccountRolePageRequest, AssignUserRolesCommand, AuthorizationSource,
    EffectiveGroupPermissionSourceRecord, EffectivePermissionOrder, EffectivePermissionPage,
    EffectivePermissionPageItem, EffectivePermissionPageRequest, EffectivePermissionRecord,
    EffectivePermissionSourceRecord, InheritedUserRoleRecord, RevokeUserRolesCommand,
    RoleUserPageRequest, UserRoleGrant, UserRoleGrantPage, UserRoleGrantPageItem,
    UserRoleMutationResult, UserRoleOrder, UserRolePage, UserRolePageItem, UserRolePageRequest,
    UserRoleRecord,
};
