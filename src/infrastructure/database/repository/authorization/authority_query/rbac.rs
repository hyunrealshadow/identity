//! SeaORM implementation of business RBAC token authorization reads.
//!
//! Every public read runs in one repeatable-read transaction. Missing users,
//! resources or scope rows fail closed.

use identity_domain::{
    authorization::{
        AuthorityQueryError, AuthorizationVersion, GroupMembershipOid, GroupOid, GroupRoleOid,
        GroupRolePath, LocalizedMetadata, PermissionCode, RbacAuthorizationState,
        RbacResourceState, ResourceOid, ResourcePermission, Role, RoleOid, RolePermission,
        RolePermissionOid, ScopeOid, UserRole, UserRoleOid,
    },
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, JoinType, QueryFilter, QueryOrder,
    QuerySelect, RelationTrait,
    sea_query::{Alias, Expr},
};
use serde_json::Value;
use uuid::Uuid;

use super::{PgAuthorityQueryRepository, corrupt, storage};
use crate::database::repository::authorization::support::resource_id_of;
use crate::database::{
    entity::{
        group_membership, group_role, resource, role, role_permission, scope, user, user_group,
        user_role,
    },
    repository::{
        authorization::graph::{
            direct_role_ids, group_role_ids, live_group, live_group_role, live_membership,
            live_user_role,
        },
        localized::{self, LocalizedJsonError},
        sql_support::{begin_snapshot, utc},
    },
    timestamp::DbTimestamp,
};

fn localized_error(_error: LocalizedJsonError) -> AuthorityQueryError {
    corrupt()
}

fn localized_metadata(
    names: Value,
    descriptions: Value,
) -> Result<LocalizedMetadata, AuthorityQueryError> {
    localized::decode_metadata(names, descriptions).map_err(localized_error)
}

fn authorization_version(value: Uuid) -> AuthorizationVersion {
    AuthorizationVersion::from_uuid(value)
}

async fn load_resource_state<C: ConnectionTrait>(
    db: &C,
    resource_uri: &str,
) -> Result<RbacResourceState, AuthorityQueryError> {
    let resource = resource::Entity::find()
        .filter(resource::Column::Uri.eq(resource_uri))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(AuthorityQueryError::ResourceNotFound)?;
    let resource_oid = ResourceOid::from_uuid(resource.oid);
    let resource_uri = resource.uri;
    let enabled = resource.enabled;
    let permissions = scope::Entity::find()
        .filter(scope::Column::ResourceId.eq(resource.id))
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
                oid: ScopeOid::from_uuid(model.oid),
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
        .collect::<Result<Vec<_>, AuthorityQueryError>>()?;

    let accepted_scopes = permissions
        .iter()
        .map(|permission| permission.scope.clone())
        .collect();

    Ok(RbacResourceState {
        resource_oid,
        resource_uri,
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
) -> Result<CurrentUser, AuthorityQueryError> {
    let user = user::Entity::find()
        .filter(user::Column::Oid.eq(user_oid.as_uuid()))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(AuthorityQueryError::UserNotFound)?;
    let now = Timestamp::now();
    // Match login semantics: an expired temporary lock no longer blocks the
    // user, while a permanent lock (or one that has not expired) does.
    let locked = user.locked && user.locked_until.is_none_or(|until| utc(until) > now);

    Ok(CurrentUser {
        id: user.id,
        oid: UserOid::from_uuid(user.oid),
        enabled: user.enabled,
        locked,
    })
}

async fn load_bindings<C: ConnectionTrait>(
    db: &C,
    user: &CurrentUser,
) -> Result<Vec<UserRole>, AuthorityQueryError> {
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
            Option<DbTimestamp>,
            Uuid,
            DbTimestamp,
            Option<DbTimestamp>,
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
                    oid: UserRoleOid::from_uuid(oid),
                    user_oid: user.oid,
                    role_oid: RoleOid::from_uuid(role),
                    granted_by_user_oid: granted_by.map(UserOid::from_uuid),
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
) -> Result<Vec<GroupRolePath>, AuthorityQueryError> {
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
            membership_oid: GroupMembershipOid::from_uuid(membership),
            group_oid: GroupOid::from_uuid(group),
            group_role_oid: GroupRoleOid::from_uuid(group_role),
            role_oid: RoleOid::from_uuid(role),
        })
        .collect())
}

async fn load_roles<C: ConnectionTrait>(
    db: &C,
    user_id: i64,
) -> Result<Vec<Role>, AuthorityQueryError> {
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
                oid: RoleOid::from_uuid(model.oid),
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
) -> Result<Vec<RolePermission>, AuthorityQueryError> {
    let rows = role_permission::Entity::find()
        .select_only()
        .column(role_permission::Column::Oid)
        .column(role::Column::Oid)
        .column(scope::Column::Oid)
        .column(role_permission::Column::CreatedAt)
        .inner_join(role::Entity)
        .inner_join(scope::Entity)
        .filter(scope::Column::ResourceId.in_subquery(resource_id_of(resource_oid)))
        .filter(scope::Column::Enabled.eq(true))
        .filter(role::Column::Enabled.eq(true))
        .order_by_asc(role_permission::Column::Id)
        .into_tuple::<(Uuid, Uuid, Uuid, DbTimestamp)>()
        .all(db)
        .await
        .map_err(storage)?;
    Ok(rows
        .into_iter()
        .map(|(oid, role, scope, created_at)| RolePermission {
            oid: RolePermissionOid::from_uuid(oid),
            role_oid: RoleOid::from_uuid(role),
            permission_oid: ScopeOid::from_uuid(scope),
            created_at: utc(created_at),
        })
        .collect())
}

async fn load_state(
    txn: &sea_orm::DatabaseTransaction,
    user: UserOid,
    resource_uri: &str,
) -> Result<RbacAuthorizationState, AuthorityQueryError> {
    let resource = load_resource_state(txn, resource_uri).await?;
    let user = load_user(txn, user).await?;
    let bindings = load_bindings(txn, &user).await?;
    let group_paths = load_group_paths(txn, user.id).await?;
    let roles = load_roles(txn, user.id).await?;
    let memberships = load_memberships(txn, resource.resource_oid).await?;
    Ok(RbacAuthorizationState {
        resource,
        user_oid: user.oid,
        user_enabled: user.enabled,
        user_locked: user.locked,
        bindings,
        group_paths,
        roles,
        memberships,
    })
}

impl PgAuthorityQueryRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rbac_authorization.resource_state"))]
    pub(super) async fn load_resource_state_snapshot(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, AuthorityQueryError> {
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
    pub(super) async fn load_authorization_state_snapshot(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let state = load_state(&txn, user, resource_uri).await;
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
}
