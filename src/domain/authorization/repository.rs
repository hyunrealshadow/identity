//! Aggregate and query repository ports for the authorization bounded context.
//!
//! Application code depends on these four narrow ports:
//! - [`ResourceRepository`]: `ApiResource` aggregate, child `Scope`, and `ClientScope`.
//! - [`RoleRepository`]: `Role` aggregate, child `RolePermission`, and direct `UserRole`.
//! - [`GroupRepository`]: `Group` aggregate, child `GroupMembership`, and `GroupRole`.
//! - [`AuthorityQueryRepository`]: cross-aggregate authority evaluation, runtime
//!   scope/resource catalog queries, and effective/account role & permission projections.

use std::{error::Error as StdError, sync::Arc};

use async_trait::async_trait;
use uuid::Uuid;

use crate::{
    authorization::{
        authority::{ClientScopeAuthority, ManagementAuthorizationError, UserPermissionAuthority},
        group::{
            AccountGroup, AccountGroupQuery, AddGroupMemberTransaction, CreateGroupTransaction,
            DeleteGroupResult, DeleteGroupTransaction, Group, GroupFilter, GroupMembership,
            GroupMembershipMutationResult, GroupMembershipQuery, GroupQuery, GroupRole,
            GroupRoleMutationResult, GroupRoleQuery, GroupStateTransaction,
            RemoveGroupMemberTransaction, SetGroupRolesTransaction, UpdateGroupTransaction,
        },
        ids::{GroupOid, ResourceOid, RoleOid, ScopeOid},
        projection::{
            AccountPermission, AccountPermissionQuery, AccountRoleGrant, AccountRoleQuery,
            AuthorizationSource, EffectivePermissionPageData, EffectivePermissionQuery,
            RbacAuthorizationState, RbacResourceState, UserRoleGrantPageData, UserRoleGrantQuery,
        },
        resource::{
            ApiResource, ClientScope, ClientScopeQuery, ClientScopeSetResult,
            CreateResourceTransaction, CreateScopeTransaction, OAuthResource, ResourceQuery,
            ResourceStateTransaction, Scope, ScopeDescription, ScopeFilter, ScopeQuery,
            ScopeStateTransaction, SetClientScopesTransaction, UpdateResourceTransaction,
            UpdateScopeTransaction,
        },
        role::{
            AssignUserRolesTransaction, CreateRoleTransaction, RevokeUserRolesTransaction, Role,
            RoleFilter, RoleQuery, RoleStateTransaction, SetRolePermissionsTransaction,
            UpdateRoleTransaction, UserRoleMutationResult, UserRolePageData, UserRoleQuery,
        },
    },
    client::model::ClientOid,
    oauth_grant::AccessTokenPrincipal,
    pagination::Page,
    user::UserOid,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationEntityKind {
    Resource,
    Scope,
    Role,
    Binding,
    User,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDuplicateKind {
    ResourceUri,
    ScopeCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationProtectedKind {
    ReservedResource,
    BuiltInScope,
    BuiltInClient,
    BuiltInRole,
    BuiltInGroup,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorizationRepositoryError {
    #[error("authorization storage failure")]
    Storage(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("authorization recheck failed")]
    Authorization(#[source] ManagementAuthorizationError),
    #[error("authorization audit commit failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("no recoverable authorization administrator remains")]
    LastRecoverableAdministrator,
    #[error("persisted authorization record is malformed")]
    CorruptRecord,
    #[error("authorization record not found: {0:?}")]
    NotFound(AuthorizationEntityKind),
    #[error("optimistic version conflict; current version is {current_version}")]
    VersionConflict { current_version: Uuid },
    #[error("user version is stale; current is {current_version}")]
    UserVersionStale { current_version: Uuid },
    #[error("client management policy version is stale; current is {current_version}")]
    PolicyVersionStale { current_version: Uuid },
    #[error("duplicate authorization identity: {0:?}")]
    Duplicate(AuthorizationDuplicateKind),
    #[error("protected authorization object: {0:?}")]
    Protected(AuthorizationProtectedKind),
    #[error("scope is not a non-reserved business scope: {scope}")]
    ScopeNotBusiness { scope: String },
    #[error("scope cannot be granted to a client itself: {scope}")]
    ClientGrantNotAllowed { scope: String },
    #[error("scope code is not a valid permission code: {code}")]
    InvalidPermissionCode { code: String },
    #[error("authorization collection exceeds the limit of {limit}")]
    LimitExceeded { limit: u32 },
    #[error("role is disabled and cannot be newly assigned: {role_oid}")]
    RoleDisabled { role_oid: RoleOid },
    #[error("user does not have an active binding for role: {role_oid}")]
    RoleNotAssigned { role_oid: RoleOid },
    #[error("the update does not change any field")]
    EmptyUpdate,
    #[error("the built-in definition identity conflicts with an existing custom object")]
    BuiltInIdentityConflict,
    #[error(
        "the operation would grant a permission outside the actor's pre-change authority: {permission}"
    )]
    DelegationCeilingExceeded { permission: String },
    #[error("built-in permission reference is invalid: {permission}")]
    InvalidBuiltInPermissionReference { permission: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEntityKind {
    Group,
    Membership,
    RoleBinding,
    User,
    Role,
}

#[derive(Debug, thiserror::Error)]
pub enum GroupRepositoryError {
    #[error("group storage failure")]
    Storage(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("group authorization recheck failed")]
    Authorization(#[source] ManagementAuthorizationError),
    #[error("group audit commit failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("the last recoverable authorization administrator would be removed")]
    LastRecoveryProtected,
    #[error("persisted group record is malformed")]
    CorruptRecord,
    #[error("group record not found: {0:?}")]
    NotFound(GroupEntityKind),
    #[error("optimistic group version conflict; current version is {current_version}")]
    VersionConflict { current_version: Uuid },
    #[error("built-in group definitions are immutable")]
    BuiltInProtected,
    #[error("the group is disabled")]
    GroupDisabled,
    #[error("an assigned role is disabled: {role_oid}")]
    RoleDisabled { role_oid: RoleOid },
    #[error("the new delegated permission exceeds the actor's pre-change authority: {scope}")]
    DelegationCeilingExceeded { scope: String },
    #[error("the user is already an active member of the group")]
    MembershipAlreadyActive,
    #[error("the user is not an active member of the group")]
    MembershipNotActive,
    #[error("group metadata is invalid: {field}")]
    InvalidMetadata { field: String },
    #[error("the update does not change any field")]
    EmptyUpdate,
    #[error("group collection exceeds the limit of {limit}")]
    LimitExceeded { limit: u32 },
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorityQueryError {
    #[error("authorization query storage failure")]
    Storage(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("persisted authorization record is malformed")]
    CorruptRecord,
    #[error("authorization resource was not found")]
    ResourceNotFound,
    #[error("authorization user was not found")]
    UserNotFound,
}

/// Transactional repository for API resources, owned scopes, and client scope assignments.
#[async_trait]
pub trait ResourceRepository: Send + Sync {
    async fn list_resources(
        &self,
        query: ResourceQuery,
    ) -> Result<Page<ApiResource>, AuthorizationRepositoryError>;

    async fn find_resource(
        &self,
        oid: ResourceOid,
    ) -> Result<Option<ApiResource>, AuthorizationRepositoryError>;

    async fn create_resource(
        &self,
        command: CreateResourceTransaction,
    ) -> Result<ApiResource, AuthorizationRepositoryError>;

    async fn update_resource(
        &self,
        command: UpdateResourceTransaction,
    ) -> Result<ApiResource, AuthorizationRepositoryError>;

    async fn set_resource_enabled(
        &self,
        command: ResourceStateTransaction,
        enabled: bool,
    ) -> Result<ApiResource, AuthorizationRepositoryError>;

    async fn count_scopes(&self, filter: ScopeFilter) -> Result<u64, AuthorizationRepositoryError>;

    async fn list_scopes(
        &self,
        query: ScopeQuery,
    ) -> Result<Page<Scope>, AuthorizationRepositoryError>;

    async fn find_scope(
        &self,
        oid: ScopeOid,
    ) -> Result<Option<Scope>, AuthorizationRepositoryError>;

    async fn create_scope(
        &self,
        command: CreateScopeTransaction,
    ) -> Result<Scope, AuthorizationRepositoryError>;

    async fn update_scope(
        &self,
        command: UpdateScopeTransaction,
    ) -> Result<Scope, AuthorizationRepositoryError>;

    async fn set_scope_enabled(
        &self,
        command: ScopeStateTransaction,
        enabled: bool,
    ) -> Result<Scope, AuthorizationRepositoryError>;

    async fn count_client_scopes(
        &self,
        client_oid: ClientOid,
    ) -> Result<u64, AuthorizationRepositoryError>;

    async fn list_client_scopes(
        &self,
        query: ClientScopeQuery,
    ) -> Result<Page<ClientScope>, AuthorizationRepositoryError>;

    async fn set_client_scopes(
        &self,
        command: SetClientScopesTransaction,
    ) -> Result<ClientScopeSetResult, AuthorizationRepositoryError>;
}

/// Transactional repository for roles, role permissions, and direct user-role bindings.
#[async_trait]
pub trait RoleRepository: Send + Sync {
    async fn count_roles(&self, filter: RoleFilter) -> Result<u64, AuthorizationRepositoryError>;

    async fn list_roles(
        &self,
        query: RoleQuery,
    ) -> Result<Page<Role>, AuthorizationRepositoryError>;

    async fn find_role(&self, oid: RoleOid) -> Result<Option<Role>, AuthorizationRepositoryError>;

    async fn find_roles(
        &self,
        oids: Vec<RoleOid>,
    ) -> Result<Vec<Role>, AuthorizationRepositoryError>;

    async fn create_role(
        &self,
        command: CreateRoleTransaction,
    ) -> Result<Role, AuthorizationRepositoryError>;

    async fn update_role(
        &self,
        command: UpdateRoleTransaction,
    ) -> Result<Role, AuthorizationRepositoryError>;

    async fn set_role_enabled(
        &self,
        command: RoleStateTransaction,
        enabled: bool,
    ) -> Result<Role, AuthorizationRepositoryError>;

    async fn set_role_permissions(
        &self,
        command: SetRolePermissionsTransaction,
    ) -> Result<Role, AuthorizationRepositoryError>;

    async fn list_user_roles(
        &self,
        query: UserRoleQuery,
    ) -> Result<UserRolePageData, AuthorizationRepositoryError>;

    async fn assign_user_roles(
        &self,
        command: AssignUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, AuthorizationRepositoryError>;

    async fn revoke_user_roles(
        &self,
        command: RevokeUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, AuthorizationRepositoryError>;
}

/// Transactional repository for user groups, group memberships, and group-role relations.
#[async_trait]
pub trait GroupRepository: Send + Sync {
    async fn count_groups(&self, filter: GroupFilter) -> Result<u64, GroupRepositoryError>;

    async fn list_groups(&self, query: GroupQuery) -> Result<Page<Group>, GroupRepositoryError>;

    async fn find_group(&self, oid: GroupOid) -> Result<Option<Group>, GroupRepositoryError>;

    async fn find_groups(&self, oids: Vec<GroupOid>) -> Result<Vec<Group>, GroupRepositoryError>;

    async fn count_account_groups(&self, user_oid: UserOid) -> Result<u64, GroupRepositoryError>;

    async fn list_account_groups(
        &self,
        query: AccountGroupQuery,
    ) -> Result<Page<AccountGroup>, GroupRepositoryError>;

    async fn list_group_memberships(
        &self,
        query: GroupMembershipQuery,
    ) -> Result<Page<GroupMembership>, GroupRepositoryError>;

    async fn list_group_roles(
        &self,
        query: GroupRoleQuery,
    ) -> Result<Page<GroupRole>, GroupRepositoryError>;

    async fn create_group(
        &self,
        command: CreateGroupTransaction,
    ) -> Result<Group, GroupRepositoryError>;

    async fn update_group(
        &self,
        command: UpdateGroupTransaction,
    ) -> Result<Group, GroupRepositoryError>;

    async fn set_group_enabled(
        &self,
        command: GroupStateTransaction,
        enabled: bool,
    ) -> Result<Group, GroupRepositoryError>;

    async fn delete_group(
        &self,
        command: DeleteGroupTransaction,
    ) -> Result<DeleteGroupResult, GroupRepositoryError>;

    async fn add_group_member(
        &self,
        command: AddGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupRepositoryError>;

    async fn remove_group_member(
        &self,
        command: RemoveGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupRepositoryError>;

    async fn set_group_roles(
        &self,
        command: SetGroupRolesTransaction,
    ) -> Result<GroupRoleMutationResult, GroupRepositoryError>;
}

/// Read-only cross-aggregate query port for live authorization evaluation,
/// OAuth resource/scope catalog lookups, and effective permission projections.
#[async_trait]
pub trait AuthorityQueryRepository: Send + Sync {
    async fn find_user_permission_authority(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserPermissionAuthority>, AuthorityQueryError>;

    async fn find_client_scope_authority(
        &self,
        client_oid: ClientOid,
    ) -> Result<Option<ClientScopeAuthority>, AuthorityQueryError>;

    async fn resource_state(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, AuthorityQueryError>;

    async fn authorization_state(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, AuthorityQueryError>;

    async fn find_resource_by_uri(
        &self,
        uri: &str,
    ) -> Result<Option<OAuthResource>, AuthorityQueryError>;

    async fn client_scope_codes(
        &self,
        _client: ClientOid,
        _resource_uri: &str,
        _principal: AccessTokenPrincipal,
    ) -> Result<Option<Vec<String>>, AuthorityQueryError> {
        Ok(None)
    }

    async fn client_protocol_scope_codes(
        &self,
        _client: ClientOid,
    ) -> Result<Option<Vec<String>>, AuthorityQueryError> {
        Ok(None)
    }

    async fn list_scope_names(&self) -> Result<Vec<String>, AuthorityQueryError>;

    async fn find_scope_descriptions(
        &self,
        names: &[&str],
    ) -> Result<Vec<ScopeDescription>, AuthorityQueryError>;

    async fn list_scope_names_for_resources(
        &self,
        _resources: &[String],
    ) -> Result<Vec<String>, AuthorityQueryError> {
        self.list_scope_names().await
    }

    async fn find_scope_descriptions_for_resources(
        &self,
        names: &[&str],
        _resources: &[String],
    ) -> Result<Vec<ScopeDescription>, AuthorityQueryError> {
        self.find_scope_descriptions(names).await
    }

    async fn list_user_role_grants(
        &self,
        query: UserRoleGrantQuery,
    ) -> Result<UserRoleGrantPageData, AuthorityQueryError>;

    async fn count_effective_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: ResourceOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError>;

    async fn list_effective_permissions(
        &self,
        query: EffectivePermissionQuery,
    ) -> Result<EffectivePermissionPageData, AuthorityQueryError>;

    async fn count_account_roles(
        &self,
        user_oid: UserOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError>;

    async fn list_account_roles(
        &self,
        query: AccountRoleQuery,
    ) -> Result<Page<AccountRoleGrant>, AuthorityQueryError>;

    async fn count_account_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: Option<ResourceOid>,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError>;

    async fn list_account_permissions(
        &self,
        query: AccountPermissionQuery,
    ) -> Result<Page<AccountPermission>, AuthorityQueryError>;
}

pub type SharedResourceRepository = Arc<dyn ResourceRepository>;
pub type SharedRoleRepository = Arc<dyn RoleRepository>;
pub type SharedGroupRepository = Arc<dyn GroupRepository>;
pub type SharedAuthorityQueryRepository = Arc<dyn AuthorityQueryRepository>;
