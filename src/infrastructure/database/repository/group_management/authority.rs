//! Transaction-scoped group authority and delegation-ceiling reads.
//!
//! The actor's current management permissions come from the user-permission
//! authority helper in the same transaction; the delegation ceiling uses
//! exactly those PRE-change permissions.

use std::collections::BTreeSet;

use identity_application::{
    authorization::{
        CurrentManagementAuthority, ManagementAuthority, ManagementAuthorizationError,
    },
    rbac::{GroupEntityKind, GroupManagementRepositoryError},
};
use identity_domain::{
    authorization::ManagementScope, openid_connect::API_RESOURCE, user::UserOid,
};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect,
    sea_query::SelectStatement,
};

use super::support::{corrupt, not_found, storage};
use crate::database::{
    entity::{resource, scope},
    repository::{
        authorization_graph::{self, enabled_scope_ids, granted_scope_ids, undelegable_permission},
        management_authority::recheck_authority,
    },
};

/// Re-check one exact group permission and return the actor's PRE-change
/// management permission set for the delegation ceiling. Takes the lifecycle
/// lock first.
pub(crate) async fn recheck_group_authority(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    required: ManagementScope,
) -> Result<BTreeSet<ManagementScope>, GroupManagementRepositoryError> {
    let current = recheck_authority(txn, authority, required, None).await?;
    let CurrentManagementAuthority::UserPermissions(current) = current else {
        return Err(GroupManagementRepositoryError::Authorization(
            ManagementAuthorizationError::HumanOnlyCapability { scope: required },
        ));
    };
    Ok(effective_delegation_permissions(
        &current.permissions,
        &authority.token_scopes,
    ))
}

/// Explicit delegation is a two-key capability.
///
/// The permission is only usable for grants outside the actor's own permission
/// ids when both the original token scopes and the live effective authority
/// carry `management.permission.delegate`. Missing either key falls back to the
/// pre-change subset rule. A client cannot add the capability to a token that
/// never had it, and a revoked live capability cannot be restored from the
/// token.
#[must_use]
pub(crate) fn effective_delegation_permissions(
    live: &BTreeSet<ManagementScope>,
    token_scopes: &BTreeSet<ManagementScope>,
) -> BTreeSet<ManagementScope> {
    let mut permissions = live.clone();
    if !token_scopes.contains(&ManagementScope::PermissionDelegate) {
        permissions.remove(&ManagementScope::PermissionDelegate);
    }
    permissions
}

/// Management scopes reachable through the selected roles.
///
/// Only trusted built-in management permissions on the Identity GraphQL
/// resource contribute. A custom permission cannot acquire management meaning
/// merely by carrying a `management.*` scope name.
async fn management_scopes(
    txn: &DatabaseTransaction,
    role_ids: SelectStatement,
) -> Result<BTreeSet<ManagementScope>, GroupManagementRepositoryError> {
    scope::Entity::find()
        .select_only()
        .column(scope::Column::Code)
        .inner_join(resource::Entity)
        .filter(resource::Column::Uri.eq(API_RESOURCE))
        .filter(scope::Column::Enabled.eq(true))
        .filter(scope::Column::BuiltIn.eq(true))
        .filter(scope::Column::Id.in_subquery(granted_scope_ids(role_ids)))
        .into_tuple::<String>()
        .all(txn)
        .await
        .map_err(storage)?
        .iter()
        .map(|code| ManagementScope::from_name(code).ok_or_else(corrupt))
        .collect()
}

/// Require that granting the selected roles stays inside the actor's
/// PRE-change delegation ceiling: every management capability and every
/// permission of any resource they carry must already be held by the actor,
/// unless the actor may delegate explicitly.
///
/// `actor` must be the set returned by [`recheck_group_authority`]. An
/// unfiltered live set would let a token without the delegation scope bypass
/// the ceiling.
pub(crate) async fn ensure_delegable_roles(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    actor: &BTreeSet<ManagementScope>,
    role_ids: SelectStatement,
) -> Result<(), GroupManagementRepositoryError> {
    let proposed = management_scopes(txn, role_ids.clone()).await?;
    ensure_delegation_subset(actor, &proposed)?;
    if actor.contains(&ManagementScope::PermissionDelegate) {
        return Ok(());
    }
    let permissions = enabled_scope_ids(txn, role_ids).await.map_err(storage)?;
    match undelegable_permission(txn, authority, &permissions)
        .await
        .map_err(storage)?
    {
        None => Ok(()),
        Some(scope) => Err(GroupManagementRepositoryError::DelegationCeilingExceeded { scope }),
    }
}

fn ensure_delegation_subset(
    actor: &BTreeSet<ManagementScope>,
    proposed: &BTreeSet<ManagementScope>,
) -> Result<(), GroupManagementRepositoryError> {
    if actor.contains(&ManagementScope::PermissionDelegate) {
        return Ok(());
    }
    if let Some(scope) = proposed.difference(actor).next() {
        return Err(GroupManagementRepositoryError::DelegationCeilingExceeded {
            scope: scope.name().to_owned(),
        });
    }
    Ok(())
}

pub(crate) async fn lock_user_id(
    txn: &DatabaseTransaction,
    user_oid: UserOid,
) -> Result<i64, GroupManagementRepositoryError> {
    authorization_graph::lock_user_id(txn, user_oid)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(GroupEntityKind::User))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::{TimeZone, Utc};
    use identity_application::authorization::{
        CurrentManagementAuthority, DEFAULT_RECENT_AAL2_TTL, ManagementAuthorizationError,
        ManagementAuthorizationRequest, ManagementTarget, evaluate_management_authority,
    };
    use identity_domain::{
        authorization::{
            ManagementScope,
            actor::{ActorContext, HumanAuthenticationContext, RequestId},
            authority::UserPermissionAuthority,
            ids::{AuthorizationVersion, PolicyVersion},
            snapshot::ManagementAuthorizationSnapshot,
        },
        user::UserOid,
    };
    use uuid::Uuid;

    use super::effective_delegation_permissions;

    fn scopes(scopes: &[ManagementScope]) -> BTreeSet<ManagementScope> {
        scopes.iter().copied().collect()
    }

    #[test]
    fn explicit_delegation_requires_token_and_live_capability() {
        let live = scopes(&[
            ManagementScope::GroupsWrite,
            ManagementScope::PermissionDelegate,
        ]);
        let token_with = scopes(&[
            ManagementScope::GroupsWrite,
            ManagementScope::PermissionDelegate,
        ]);
        let token_without = scopes(&[ManagementScope::GroupsWrite]);

        assert!(
            effective_delegation_permissions(&live, &token_with)
                .contains(&ManagementScope::PermissionDelegate)
        );
        assert!(
            !effective_delegation_permissions(&live, &token_without)
                .contains(&ManagementScope::PermissionDelegate)
        );
        assert!(
            !effective_delegation_permissions(
                &scopes(&[ManagementScope::GroupsWrite]),
                &token_with
            )
            .contains(&ManagementScope::PermissionDelegate)
        );

        // A token that never carried the delegate scope cannot bypass the
        // pre-change subset ceiling for a scope the live actor does not hold.
        let stripped = effective_delegation_permissions(&live, &token_without);
        assert!(
            super::ensure_delegation_subset(
                &stripped,
                &scopes(&[ManagementScope::RoleAssignmentsWrite])
            )
            .is_err()
        );
    }

    #[test]
    fn absent_delegation_keeps_the_pre_change_subset_rule() {
        let live = scopes(&[ManagementScope::GroupsWrite]);
        let token = scopes(&[ManagementScope::GroupsWrite]);
        let effective = effective_delegation_permissions(&live, &token);
        assert_eq!(effective, live);
        assert!(!effective.contains(&ManagementScope::PermissionDelegate));
    }

    #[test]
    fn group_write_rejects_a_stale_authorization_snapshot() {
        let user = UserOid(Uuid::new_v4());
        let issued = UserPermissionAuthority::new(
            user,
            AuthorizationVersion::fresh(),
            [ManagementScope::RoleAssignmentsWrite],
        );
        let policy_version = PolicyVersion::fresh();
        let snapshot =
            ManagementAuthorizationSnapshot::for_user_permissions(&issued, policy_version);
        let current = UserPermissionAuthority::new(
            user,
            AuthorizationVersion::fresh(),
            [ManagementScope::RoleAssignmentsWrite],
        );
        let current = CurrentManagementAuthority::UserPermissions(current);
        let actor = ActorContext::for_user(
            user,
            HumanAuthenticationContext::aal2(None),
            RequestId::new("group-stale-snapshot").expect("request id"),
            None,
        );
        let token_scopes = scopes(&[ManagementScope::RoleAssignmentsWrite]);
        let now = Utc.timestamp_opt(1_000, 0).single().expect("timestamp");
        let request = ManagementAuthorizationRequest {
            actor: &actor,
            token_scopes: &token_scopes,
            required: ManagementScope::RoleAssignmentsWrite,
            target: ManagementTarget::instance(),
            current_authority: Some(&current),
            snapshot: Some(&snapshot),
            credential_client_boundary: None,
            current_policy_version: policy_version,
            now,
            recent_aal2_ttl: DEFAULT_RECENT_AAL2_TTL,
        };
        assert!(matches!(
            evaluate_management_authority(&request),
            Err(ManagementAuthorizationError::SnapshotStale { .. })
        ));
    }
}
