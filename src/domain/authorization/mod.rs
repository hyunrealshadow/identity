//! Authorization bounded context: management catalog, unified RBAC aggregates,
//! live authority evaluation, and repository ports.
//!
//! Human authority comes from the unified RBAC graph. Token/client ceilings and
//! authentication requirements narrow those permissions. Machines use explicit
//! client grants; role/group names never determine admission.

pub mod actor;
pub mod authority;
pub mod boundary;
pub mod builtin;
pub mod catalog;
pub mod group;
pub mod ids;
pub mod metadata;
pub mod owner;
pub mod projection;
pub mod reason;
pub mod recovery;
pub mod repository;
pub mod resource;
pub mod role;

pub use actor::{
    ActorContext, ActorContextError, ActorPrincipal, AuthenticationAssurance,
    HumanAuthenticationContext, PrincipalKind, RequestId, TraceId,
};
pub use authority::{
    ClientScopeAuthority, ManagementAuthority, ManagementAuthorizationError,
    UserPermissionAuthority, full_management_permissions, is_trusted_management_permission,
    trusted_built_in_permission_oid,
};
pub use boundary::{
    ACCOUNT_SELF_SERVICE_SCOPES, BusinessScopeBoundaryError, STANDARD_OIDC_SCOPES,
    valid_scope_token, validate_business_scope_reference,
};
pub use builtin::{
    ADMIN_PRESET, BUILT_IN_PERMISSION_PREFIX, BUILT_IN_PRESETS, BuiltInPreset, OWNER_PRESET,
    VIEWER_PRESET, built_in_permission_oid, deterministic_oid, is_built_in_permission_oid,
};
pub use catalog::{
    HUMAN_ONLY_SCOPES, HumanAuthenticationRequirement, MANAGEMENT_SCOPE_COUNT,
    MANAGEMENT_SCOPE_PREFIX, MANAGEMENT_SCOPES, ManagementCatalogError, ManagementFlowAllowance,
    ManagementScope, ManagementScopeDefinition, ManagementScopeError, is_management_scope_name,
    is_reserved_management_name, m2m_allowed_scopes, validate_catalog,
};
pub use group::{
    AccountGroup, AccountGroupQuery, AddGroupMemberTransaction, CreateGroupTransaction,
    DeleteGroupResult, DeleteGroupTransaction, Group, GroupFilter, GroupLifecycleError,
    GroupMembership, GroupMembershipFilter, GroupMembershipMutationResult, GroupMembershipOrder,
    GroupMembershipQuery, GroupOrder, GroupQuery, GroupRole, GroupRoleFilter,
    GroupRoleMutationResult, GroupRoleOrder, GroupRoleQuery, GroupStateTransaction,
    GroupValidationError, MAX_GROUP_REASON_LENGTH, RemoveGroupMemberTransaction,
    SetGroupRolesTransaction, UpdateGroupTransaction, validate_group_default,
    validate_group_descriptions, validate_group_metadata, validate_group_names,
    validate_locale as validate_group_locale, validate_reason as validate_group_reason,
};
pub use ids::{
    AuthorizationVersion, GroupMembershipOid, GroupOid, GroupRoleOid, ResourceOid, RoleOid,
    RolePermissionOid, ScopeOid, UserRoleOid,
};
pub use metadata::{
    LANGUAGES, LocalizedMetadata, LocalizedText, LocalizedTextError, MAX_LOCALE_LENGTH,
    MAX_LOCALIZED_DESCRIPTION_LENGTH, MAX_LOCALIZED_ENTRIES, MAX_LOCALIZED_NAME_LENGTH,
    canonicalize_locale, validate_locale as validate_metadata_locale,
};
pub use owner::{
    OwnerLifecycleContext, OwnerProtectionError, OwnerTargetContext, ensure_owner_target_allowed,
    ensure_usable_owner_survives, owner_target_context,
};
pub use projection::{
    AccountPermission, AccountPermissionQuery, AccountRoleGrant, AccountRoleQuery,
    AuthorizationSource, EffectivePermissionOrder, EffectivePermissionPageData,
    EffectivePermissionQuery, InheritedUserRole, RbacAuthorizationState, RbacResourceState,
    UserRoleGrant, UserRoleGrantPageData, UserRoleGrantQuery, effective_permissions,
    effective_scope_names,
};
pub use reason::{GrantReason, GrantReasonError, MAX_GRANT_REASON_LENGTH};
pub use recovery::OwnerAccessSnapshot;
pub use repository::{
    AuthorityQueryError, AuthorityQueryRepository, AuthorizationDuplicateKind,
    AuthorizationEntityKind, AuthorizationProtectedKind, AuthorizationRepositoryError,
    GroupEntityKind, GroupRepository, GroupRepositoryError, ResourceRepository, RoleRepository,
    SharedAuthorityQueryRepository, SharedGroupRepository, SharedResourceRepository,
    SharedRoleRepository,
};
pub use resource::{
    ApiResource, ClientScope, ClientScopeAssignment, ClientScopeQuery, ClientScopeSetResult,
    CreateResourceTransaction, CreateScopeTransaction, OAuthResource, ResourceFilter,
    ResourceOrder, ResourceQuery, ResourceStateTransaction, Scope, ScopeDescription, ScopeFilter,
    ScopeOrder, ScopeQuery, ScopeStateTransaction, SetClientScopesTransaction,
    UpdateResourceTransaction, UpdateScopeTransaction, valid_resource_uri,
};
pub use role::{
    AssignUserRolesTransaction, CreateRoleTransaction, EffectiveGroupSource, EffectivePermission,
    EffectivePermissionError, EffectivePermissionSource, EffectivePermissionSources, GroupRolePath,
    PermissionCode, RbacLifecycleError, RbacValidationError, ResourcePermission,
    RevokeUserRolesTransaction, Role, RoleFilter, RoleOrder, RolePermission, RoleQuery,
    RoleStateTransaction, SetRolePermissionsTransaction, UpdateRoleTransaction, UserRole,
    UserRoleMutationResult, UserRoleOrder, UserRolePageData, UserRoleQuery,
    project_effective_permissions, project_scope_names,
};
