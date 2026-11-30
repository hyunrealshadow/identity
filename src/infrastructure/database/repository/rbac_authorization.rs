//! SeaORM implementation of business RBAC token authorization reads.
//!
//! Every public read runs in one repeatable-read transaction so the resource
//! boundary fingerprint, derived user authority fingerprint, binding identities,
//! semantic role dependency identities, memberships and enabled canonical scope
//! rows all belong to the same authoritative snapshot. Record version UUIDs
//! remain optimistic-lock tokens and are not credential authority; resource and
//! scope fingerprints are derived from semantic fields only and therefore
//! exclude display names, descriptions and serialized versions. Missing users,
//! resources or scope rows fail closed.

use std::collections::BTreeSet;

use chrono::Utc;
use identity_domain::{
    authorization::ids::AuthorizationVersion,
    client::model::ClientOid,
    rbac::{
        LocalizedMetadata, RbacAuthorizationError, RbacAuthorizationRepository,
        RbacAuthorizationState, RbacResourceState,
        authorization::{BusinessAuthorizationSnapshot, validate_business_snapshot},
        deterministic_oid,
        ids::{
            GroupMembershipOid, GroupOid, GroupRoleOid, ResourceOid, ResourcePermissionOid,
            RoleOid, RolePermissionOid, UserRoleOid,
        },
        model::{
            GroupRolePath, PermissionCode, ResourcePermission, Role, RolePermission, UserRole,
        },
    },
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, JoinType,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, RelationTrait,
    entity::prelude::DateTimeWithTimeZone,
    sea_query::{Alias, Expr},
};
use serde_json::Value;
use uuid::Uuid;

use super::authorization_graph::{
    direct_role_ids, group_role_ids, live_group, live_group_role, live_membership, live_user_role,
};
use super::localized::{self, LocalizedJsonError};
use super::sql_support::{begin_snapshot, utc};
use crate::database::{
    authority_snapshot::user_authority_fingerprint,
    client_authorization_boundary,
    entity::{
        group_membership, group_role, resource, role, role_permission, scope, user, user_group,
        user_role,
    },
};

/// Read-only business RBAC adapter.
pub struct RbacAuthorizationRepositoryImpl {
    db: DatabaseConnection,
}

impl RbacAuthorizationRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage(error: DbErr) -> RbacAuthorizationError {
    RbacAuthorizationError::Storage(Box::new(error))
}

fn corrupt() -> RbacAuthorizationError {
    RbacAuthorizationError::CorruptRecord
}

fn localized_error(_error: LocalizedJsonError) -> RbacAuthorizationError {
    corrupt()
}

fn localized_metadata(
    names: Value,
    descriptions: Value,
) -> Result<LocalizedMetadata, RbacAuthorizationError> {
    localized::decode_metadata(names, descriptions).map_err(localized_error)
}

fn authorization_version(value: Uuid) -> AuthorizationVersion {
    AuthorizationVersion::from_uuid(value)
}

/// Derive the opaque resource-boundary fingerprint from semantic resource and
/// canonical scope facts only.
///
/// Record versions are deliberately absent: they are optimistic-lock tokens,
/// not authorization identity. Display metadata (name, localized names and
/// descriptions) is also absent, so a rename does not revoke credentials. The
/// resource identity/URI/enabled flag and every enabled canonical scope's
/// OID/code/built-in flag participate.
fn resource_boundary_fingerprint(
    resource_oid: ResourceOid,
    resource_uri: &str,
    enabled: bool,
    permissions: &[ResourcePermission],
) -> Result<AuthorizationVersion, RbacAuthorizationError> {
    let mut permission_bounds = permissions
        .iter()
        .map(|permission| {
            (
                permission.oid.0.to_string(),
                permission.code.as_str().to_owned(),
                permission.scope.clone(),
                permission.built_in,
            )
        })
        .collect::<Vec<_>>();
    permission_bounds.sort();
    let encoded = serde_json::to_string(&serde_json::json!([
        resource_oid.0.to_string(),
        resource_uri,
        enabled,
        permission_bounds,
    ]))
    .map_err(|_| corrupt())?;
    Ok(authorization_version(deterministic_oid(&format!(
        "identity/authorization/resource-boundary/v2/{encoded}"
    ))))
}

async fn load_resource_state<C: ConnectionTrait>(
    db: &C,
    resource_uri: &str,
) -> Result<RbacResourceState, RbacAuthorizationError> {
    let resource = resource::Entity::find()
        .filter(resource::Column::Uri.eq(resource_uri))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(RbacAuthorizationError::ResourceNotFound)?;
    let resource_oid = ResourceOid(resource.oid);
    let resource_uri = resource.uri;
    let enabled = resource.enabled;
    let permissions = scope::Entity::find()
        .filter(scope::Column::ResourceId.eq(resource.oid))
        .filter(scope::Column::Enabled.eq(true))
        .order_by_asc(scope::Column::Code)
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|model| {
            let code = PermissionCode::parse(model.code).map_err(|_| corrupt())?;
            let scope = code.as_str().to_owned();
            Ok(ResourcePermission {
                oid: ResourcePermissionOid(model.oid),
                name: model.name,
                resource_oid,
                code,
                scope,
                description: Some(model.description),
                built_in: model.built_in,
                metadata: localized_metadata(model.names, model.descriptions)?,
                enabled: model.enabled,
                version: authorization_version(model.version),
                created_at: utc(model.created_at),
                updated_at: model.updated_at.map(utc),
            })
        })
        .collect::<Result<Vec<_>, RbacAuthorizationError>>()?;

    let policy_version =
        resource_boundary_fingerprint(resource_oid, &resource_uri, enabled, &permissions)?;
    let accepted_scopes = permissions
        .iter()
        .map(|permission| permission.scope.clone())
        .collect();

    Ok(RbacResourceState {
        resource_oid,
        resource_uri,
        policy_version,
        enabled,
        accepted_scopes,
        permissions,
    })
}

struct CurrentUser {
    id: i64,
    oid: UserOid,
    enabled: bool,
    locked: bool,
}

async fn load_user<C: ConnectionTrait>(
    db: &C,
    user_oid: UserOid,
) -> Result<CurrentUser, RbacAuthorizationError> {
    let user = user::Entity::find()
        .filter(user::Column::Oid.eq(user_oid.0))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(RbacAuthorizationError::UserNotFound)?;
    let now = Utc::now();
    // Match login semantics: an expired temporary lock no longer blocks the
    // user, while a permanent lock (or one that has not expired) does.
    let locked = user.locked && user.locked_until.is_none_or(|until| utc(until) > now);

    Ok(CurrentUser {
        id: user.id,
        oid: UserOid(user.oid),
        enabled: user.enabled,
        locked,
    })
}

async fn load_bindings<C: ConnectionTrait>(
    db: &C,
    user: &CurrentUser,
) -> Result<Vec<UserRole>, RbacAuthorizationError> {
    let granted_by = Alias::new("granted_by");
    let rows = user_role::Entity::find()
        .select_only()
        .column(user_role::Column::Oid)
        .column(role::Column::Oid)
        .expr(Expr::col((granted_by.clone(), user::Column::Oid)))
        .columns([
            user_role::Column::Reason,
            user_role::Column::Enabled,
            user_role::Column::RevokedAt,
            user_role::Column::Version,
            user_role::Column::CreatedAt,
            user_role::Column::UpdatedAt,
        ])
        .inner_join(role::Entity)
        .join_as(
            JoinType::LeftJoin,
            user_role::Relation::GrantedBy.def(),
            granted_by,
        )
        .filter(user_role::Column::UserId.eq(user.id))
        .filter(live_user_role())
        .order_by_asc(user_role::Column::Id)
        .into_tuple::<(
            Uuid,
            Uuid,
            Option<Uuid>,
            String,
            bool,
            Option<DateTimeWithTimeZone>,
            Uuid,
            DateTimeWithTimeZone,
            Option<DateTimeWithTimeZone>,
        )>()
        .all(db)
        .await
        .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(
            |(
                oid,
                role,
                granted_by,
                reason,
                enabled,
                revoked_at,
                version,
                created_at,
                updated_at,
            )| {
                UserRole {
                    oid: UserRoleOid(oid),
                    user_oid: user.oid,
                    role_oid: RoleOid(role),
                    granted_by_user_oid: granted_by.map(UserOid),
                    reason,
                    enabled,
                    revoked_at: revoked_at.map(utc),
                    version: authorization_version(version),
                    created_at: utc(created_at),
                    updated_at: updated_at.map(utc),
                }
            },
        )
        .collect())
}

/// Active group paths for one user. Membership and group-role relation keep
/// their real identities; the reader never fabricates direct bindings.
async fn load_group_paths<C: ConnectionTrait>(
    db: &C,
    user_id: i64,
) -> Result<Vec<GroupRolePath>, RbacAuthorizationError> {
    let rows = group_role::Entity::find()
        .select_only()
        .column(group_membership::Column::Oid)
        .column(user_group::Column::Oid)
        .column(group_role::Column::Oid)
        .column(role::Column::Oid)
        .inner_join(role::Entity)
        .inner_join(user_group::Entity)
        .join(
            JoinType::InnerJoin,
            group_membership::Relation::Group.def().rev(),
        )
        .filter(group_membership::Column::UserId.eq(user_id))
        .filter(live_membership())
        .filter(live_group())
        .filter(live_group_role())
        .filter(role::Column::Enabled.eq(true))
        .order_by_asc(user_group::Column::Id)
        .order_by_asc(group_role::Column::Id)
        .order_by_asc(group_membership::Column::Id)
        .into_tuple::<(Uuid, Uuid, Uuid, Uuid)>()
        .all(db)
        .await
        .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(|(membership, group, group_role, role)| GroupRolePath {
            membership_oid: GroupMembershipOid(membership),
            group_oid: GroupOid(group),
            group_role_oid: GroupRoleOid(group_role),
            role_oid: RoleOid(role),
        })
        .collect())
}

async fn load_roles<C: ConnectionTrait>(
    db: &C,
    user_id: i64,
) -> Result<Vec<Role>, RbacAuthorizationError> {
    role::Entity::find()
        .filter(
            Condition::any()
                .add(role::Column::Id.in_subquery(direct_role_ids(user_id)))
                .add(role::Column::Id.in_subquery(group_role_ids(user_id))),
        )
        .order_by_asc(role::Column::Id)
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|model| {
            Ok(Role {
                oid: RoleOid(model.oid),
                name: model.name,
                description: model.description,
                built_in: model.built_in,
                metadata: localized_metadata(model.names, model.descriptions)?,
                enabled: model.enabled,
                version: authorization_version(model.version),
                created_at: utc(model.created_at),
                updated_at: model.updated_at.map(utc),
            })
        })
        .collect()
}

async fn load_memberships<C: ConnectionTrait>(
    db: &C,
    resource_oid: ResourceOid,
) -> Result<Vec<RolePermission>, RbacAuthorizationError> {
    let rows = role_permission::Entity::find()
        .select_only()
        .column(role_permission::Column::Oid)
        .column(role::Column::Oid)
        .column(scope::Column::Oid)
        .column(role_permission::Column::CreatedAt)
        .inner_join(role::Entity)
        .inner_join(scope::Entity)
        .filter(scope::Column::ResourceId.eq(resource_oid.0))
        .filter(scope::Column::Enabled.eq(true))
        .filter(role::Column::Enabled.eq(true))
        .order_by_asc(role_permission::Column::Id)
        .into_tuple::<(Uuid, Uuid, Uuid, DateTimeWithTimeZone)>()
        .all(db)
        .await
        .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(|(oid, role, scope, created_at)| RolePermission {
            oid: RolePermissionOid(oid),
            role_oid: RoleOid(role),
            permission_oid: ResourcePermissionOid(scope),
            created_at: utc(created_at),
        })
        .collect())
}

async fn load_state(
    txn: &sea_orm::DatabaseTransaction,
    user: Option<UserOid>,
    resource_uri: &str,
) -> Result<RbacAuthorizationState, RbacAuthorizationError> {
    let resource = load_resource_state(txn, resource_uri).await?;
    match user {
        Some(user_oid) => {
            let current_user = load_user(txn, user_oid).await?;
            let bindings = load_bindings(txn, &current_user).await?;
            let group_paths = load_group_paths(txn, current_user.id).await?;
            let roles = load_roles(txn, current_user.id).await?;
            let memberships = load_memberships(txn, resource.resource_oid).await?;
            // Derived from the same repeatable-read view as the permission
            // rows above. The user record version is intentionally not used.
            let authority_fingerprint = user_authority_fingerprint(txn, current_user.oid)
                .await
                .map_err(storage)?;
            Ok(RbacAuthorizationState {
                resource,
                user_oid: Some(current_user.oid),
                user_authorization_version: Some(authority_fingerprint),
                user_enabled: Some(current_user.enabled),
                user_locked: Some(current_user.locked),
                bindings,
                group_paths,
                roles,
                memberships,
            })
        }
        None => Ok(RbacAuthorizationState {
            resource,
            user_oid: None,
            user_authorization_version: None,
            user_enabled: None,
            user_locked: None,
            bindings: Vec::new(),
            group_paths: Vec::new(),
            roles: Vec::new(),
            memberships: Vec::new(),
        }),
    }
}

#[async_trait::async_trait]
impl RbacAuthorizationRepository for RbacAuthorizationRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rbac_authorization.resource_state"))]
    async fn resource_state(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, RbacAuthorizationError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let state = load_resource_state(&txn, resource_uri).await;
        match state {
            Ok(state) => {
                txn.commit().await.map_err(storage)?;
                Ok(state)
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(error)
            }
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rbac_authorization.authorization_state"))]
    async fn authorization_state(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, RbacAuthorizationError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let state = load_state(&txn, Some(user), resource_uri).await;
        match state {
            Ok(state) => {
                txn.commit().await.map_err(storage)?;
                Ok(state)
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(error)
            }
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rbac_authorization.validate_snapshot"))]
    async fn validate_snapshot(
        &self,
        snapshot: &BusinessAuthorizationSnapshot,
    ) -> Result<RbacAuthorizationState, RbacAuthorizationError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let state = load_state(&txn, snapshot.user_oid, &snapshot.resource_uri).await;
        let state = match state {
            Ok(state) => state,
            Err(error) => {
                let _ = txn.rollback().await;
                return Err(error);
            }
        };
        if let Err(error) = validate_business_snapshot(snapshot, &state) {
            let _ = txn.rollback().await;
            return Err(RbacAuthorizationError::Snapshot(error));
        }
        txn.commit().await.map_err(storage)?;
        Ok(state)
    }

    async fn client_scope_codes(
        &self,
        client: ClientOid,
        resource_uri: &str,
    ) -> Result<BTreeSet<String>, RbacAuthorizationError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let result = async {
            let client_id = client_authorization_boundary::client_id_by_oid(&txn, client)
                .await
                .map_err(storage)?
                .ok_or(RbacAuthorizationError::ResourceNotFound)?;
            let present = resource::Entity::find()
                .filter(resource::Column::Uri.eq(resource_uri))
                .count(&txn)
                .await
                .map_err(storage)?;
            if present == 0 {
                return Err(RbacAuthorizationError::ResourceNotFound);
            }
            client_authorization_boundary::client_scope_codes(&txn, client_id, resource_uri, false)
                .await
                .map_err(storage)
        }
        .await;
        match result {
            Ok(codes) => {
                txn.commit().await.map_err(storage)?;
                Ok(codes.into_iter().collect())
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(error)
            }
        }
    }
}
