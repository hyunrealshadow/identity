//! Pre-change delegation ceiling and trusted built-in permission reference
//! checks for RBAC mutations.
//!
//! The actor's authoritative effective permissions are read from the same
//! direct and group relation tables used for runtime authorization. They are
//! read before the proposed write, so a mutation cannot use the permissions it
//! is about to create to authorize itself.

use std::collections::BTreeSet;

use identity_application::{
    authorization::{ManagementAuthority, ManagementAuthorizationError},
    rbac::{RbacManagementRepositoryError, ScopeOid},
};
use identity_domain::{authorization::ManagementScope, openid_connect::API_RESOURCE, rbac};
use jiff::Timestamp;
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter};

use super::support::storage;
use crate::database::{
    entity::{resource, scope},
    repository::{
        authorization,
        authorization_graph::undelegable_permission,
        management_authority::{client_holds_management_scope, recent_authentication_ttl},
    },
};

/// Reject any newly added permission ID outside the actor's pre-change
/// effective permission set. Removing authority is not gated by this ceiling.
pub(crate) async fn ensure_delegable_permissions(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    added_permission_ids: &BTreeSet<i64>,
) -> Result<(), RbacManagementRepositoryError> {
    let Some(permission) = undelegable_permission(txn, authority, added_permission_ids)
        .await
        .map_err(storage)?
    else {
        return Ok(());
    };
    if authority
        .token_scopes
        .contains(&ManagementScope::PermissionDelegate)
        && let Some((user_oid, authentication)) = authority.actor.principal.as_user()
        && client_holds_management_scope(txn, authority, ManagementScope::PermissionDelegate)
            .await
            .map_err(storage)?
    {
        let current = authorization::load_user_permission_authority(txn, user_oid)
            .await
            .map_err(storage)?;
        if current.is_some_and(|current| {
            current
                .permissions
                .contains(&ManagementScope::PermissionDelegate)
        }) {
            let recent_aal2_ttl = recent_authentication_ttl(txn).await;
            if !authentication.is_recent_aal2(Timestamp::now(), recent_aal2_ttl) {
                return Err(RbacManagementRepositoryError::Authorization(
                    ManagementAuthorizationError::RecentAuthenticationRequired,
                ));
            }
            return Ok(());
        }
    }
    Err(RbacManagementRepositoryError::DelegationCeilingExceeded { permission })
}

/// Validate references to trusted built-in scope rows.
///
/// A custom role may reference a built-in management scope, but the row must
/// still match the compiled catalog: the deterministic scope OID, exact code,
/// built-in flag and the reserved first-party API resource. A database flag
/// alone never creates a capability.
pub(crate) async fn validate_built_in_permission_references(
    txn: &DatabaseTransaction,
    scope_oids: &[ScopeOid],
) -> Result<(), RbacManagementRepositoryError> {
    if scope_oids.is_empty() {
        return Ok(());
    }
    let rows = scope::Entity::find()
        .find_also_related(resource::Entity)
        .filter(scope::Column::Oid.is_in(scope_oids.iter().map(|oid| oid.0)))
        .filter(scope::Column::BuiltIn.eq(true))
        .all(txn)
        .await
        .map_err(storage)?;
    for (scope, resource) in rows {
        let trusted = ManagementScope::from_name(&scope.code).is_some_and(|management_scope| {
            rbac::built_in_permission_oid(management_scope).0 == scope.oid
        }) && resource.is_some_and(|resource| resource.uri == API_RESOURCE);
        if !trusted {
            return Err(
                RbacManagementRepositoryError::InvalidBuiltInPermissionReference {
                    permission: scope.code,
                },
            );
        }
    }
    Ok(())
}
