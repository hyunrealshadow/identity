//! Reads over the user/group/role/scope graph shared by authorization
//! management, delegation checks and seeds.
//!
//! Direct role paths and group role paths are defined once here. A path is live
//! while every binding on it is enabled and unrevoked and its role (and group)
//! is enabled.

use std::collections::BTreeSet;

use identity_application::authorization::ManagementAuthority;
use identity_domain::{
    audit::{AuditRef, AuditTargetKind},
    authorization::{GroupOid, RoleOid},
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, QueryTrait,
    sea_query::{Expr, ExprTrait, Query, SelectStatement},
};
use uuid::Uuid;

use crate::database::entity::{
    group_membership, group_role, resource, role, role_permission, scope, user, user_group,
    user_role,
};

/// Enabled, unrevoked direct role bindings.
pub(crate) fn live_user_role() -> Condition {
    Condition::all()
        .add(user_role::Column::Enabled.eq(true))
        .add(user_role::Column::RevokedAt.is_null())
}

/// Enabled, unrevoked group memberships.
pub(crate) fn live_membership() -> Condition {
    Condition::all()
        .add(group_membership::Column::Enabled.eq(true))
        .add(group_membership::Column::RevokedAt.is_null())
}

/// Enabled, unrevoked group role bindings.
pub(crate) fn live_group_role() -> Condition {
    Condition::all()
        .add(group_role::Column::Enabled.eq(true))
        .add(group_role::Column::RevokedAt.is_null())
}

/// Enabled groups.
pub(crate) fn live_group() -> Condition {
    Condition::all().add(user_group::Column::Enabled.eq(true))
}

/// Enabled roles reached by a user through live direct bindings.
pub(crate) fn direct_role_ids(user_id: impl Into<Expr>) -> SelectStatement {
    user_role::Entity::find()
        .select_only()
        .column(user_role::Column::RoleId)
        .inner_join(role::Entity)
        .filter(Expr::col((user_role::Entity, user_role::Column::UserId)).eq(user_id.into()))
        .filter(live_user_role())
        .filter(role::Column::Enabled.eq(true))
        .into_query()
}

/// Enabled roles reached by a user through live group paths.
pub(crate) fn group_role_ids(user_id: impl Into<Expr>) -> SelectStatement {
    group_role::Entity::find()
        .select_only()
        .column(group_role::Column::RoleId)
        .inner_join(role::Entity)
        .inner_join(user_group::Entity)
        .filter(live_group_role())
        .filter(live_group())
        .filter(role::Column::Enabled.eq(true))
        .filter(
            group_role::Column::GroupId.in_subquery(
                group_membership::Entity::find()
                    .select_only()
                    .column(group_membership::Column::GroupId)
                    .filter(
                        Expr::col((group_membership::Entity, group_membership::Column::UserId))
                            .eq(user_id.into()),
                    )
                    .filter(live_membership())
                    .into_query(),
            ),
        )
        .into_query()
}

/// Enabled roles bound to a group, whatever the group's own state.
pub(crate) fn bound_role_ids(group_id: i64) -> SelectStatement {
    group_role::Entity::find()
        .select_only()
        .column(group_role::Column::RoleId)
        .inner_join(role::Entity)
        .filter(group_role::Column::GroupId.eq(group_id))
        .filter(live_group_role())
        .filter(role::Column::Enabled.eq(true))
        .into_query()
}

/// Enabled roles among `role_ids`.
pub(crate) fn enabled_role_ids(role_ids: impl IntoIterator<Item = i64>) -> SelectStatement {
    role::Entity::find()
        .select_only()
        .column(role::Column::Id)
        .filter(role::Column::Id.is_in(role_ids))
        .filter(role::Column::Enabled.eq(true))
        .into_query()
}

/// Scopes granted to any of the selected roles.
pub(crate) fn granted_scope_ids(role_ids: SelectStatement) -> SelectStatement {
    Query::select()
        .column((role_permission::Entity, role_permission::Column::ScopeId))
        .from(role_permission::Entity)
        .and_where(
            Expr::col((role_permission::Entity, role_permission::Column::RoleId))
                .in_subquery(role_ids),
        )
        .to_owned()
}

/// Scopes of an enabled API resource that a user holds through live direct or
/// group paths, whatever the scopes' own state.
pub(crate) fn held_resource_scopes(
    user_id: impl Into<Expr>,
    resource_uri: &str,
) -> sea_orm::Select<scope::Entity> {
    let user_id = user_id.into();
    scope::Entity::find()
        .inner_join(resource::Entity)
        .filter(resource::Column::Enabled.eq(true))
        .filter(resource::Column::Uri.eq(resource_uri))
        .filter(
            Condition::any()
                .add(
                    scope::Column::Id
                        .in_subquery(granted_scope_ids(direct_role_ids(user_id.clone()))),
                )
                .add(scope::Column::Id.in_subquery(granted_scope_ids(group_role_ids(user_id)))),
        )
}

/// Enabled scopes granted to any of the selected roles.
pub(crate) async fn enabled_scope_ids<C: ConnectionTrait>(
    db: &C,
    role_ids: SelectStatement,
) -> Result<BTreeSet<i64>, DbErr> {
    Ok(scope::Entity::find()
        .select_only()
        .column(scope::Column::Id)
        .filter(scope::Column::Enabled.eq(true))
        .filter(scope::Column::Id.in_subquery(granted_scope_ids(role_ids)))
        .into_tuple::<i64>()
        .all(db)
        .await?
        .into_iter()
        .collect())
}

/// Permission rows `user` currently holds through live direct or group paths.
/// Read before a proposed write, this is the actor's delegation ceiling.
async fn held_permission_ids(
    txn: &DatabaseTransaction,
    user: UserOid,
) -> Result<BTreeSet<i64>, DbErr> {
    let Some(user_id) = user_id_by_oid(txn, user).await? else {
        return Ok(BTreeSet::new());
    };
    let mut held = enabled_scope_ids(txn, direct_role_ids(user_id)).await?;
    held.append(&mut enabled_scope_ids(txn, group_role_ids(user_id)).await?);
    Ok(held)
}

/// Code of the first proposed permission outside the actor's pre-change
/// permission set, or `None` when every one may be delegated.
///
/// A client actor has no delegation ceiling of its own: management writes that
/// change authority are human-only, so it may delegate nothing.
pub(crate) async fn undelegable_permission(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    proposed: &BTreeSet<i64>,
) -> Result<Option<String>, DbErr> {
    if proposed.is_empty() {
        return Ok(None);
    }
    let held = match authority.actor.principal.as_user() {
        Some((actor, _)) => held_permission_ids(txn, actor).await?,
        None => BTreeSet::new(),
    };
    let missing: Vec<i64> = proposed.difference(&held).copied().collect();
    if missing.is_empty() {
        return Ok(None);
    }
    scope::Entity::find()
        .select_only()
        .column(scope::Column::Code)
        .filter(scope::Column::Id.is_in(missing))
        .order_by_asc(scope::Column::Id)
        .limit(1)
        .into_tuple::<String>()
        .one(txn)
        .await?
        .map(Some)
        .ok_or_else(|| DbErr::RecordNotFound("proposed permission is missing".to_owned()))
}

pub(crate) struct LockedRole {
    pub id: i64,
    pub oid: RoleOid,
    pub name: String,
    pub enabled: bool,
}

impl LockedRole {
    pub(crate) fn audit_ref(&self) -> AuditRef {
        AuditRef::new(
            AuditTargetKind::Role,
            Uuid::from(self.oid),
            self.name.clone(),
        )
    }
}

/// Lock the requested roles in row-id order. `None` when any is missing.
pub(crate) async fn lock_roles(
    txn: &DatabaseTransaction,
    role_oids: &[RoleOid],
) -> Result<Option<Vec<LockedRole>>, DbErr> {
    if role_oids.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let roles = role::Entity::find()
        .filter(role::Column::Oid.is_in(role_oids.iter().map(RoleOid::as_uuid)))
        .order_by_asc(role::Column::Id)
        .lock_exclusive()
        .all(txn)
        .await?;
    if roles.len() != role_oids.len() {
        return Ok(None);
    }
    Ok(Some(
        roles
            .into_iter()
            .map(|model| LockedRole {
                id: model.id,
                oid: RoleOid::from_uuid(model.oid),
                name: model.name,
                enabled: model.enabled,
            })
            .collect(),
    ))
}

pub(crate) async fn user_id_by_oid<C: ConnectionTrait>(
    db: &C,
    oid: UserOid,
) -> Result<Option<i64>, DbErr> {
    user_id(oid).into_tuple::<i64>().one(db).await
}

/// [`user_id_by_oid`] holding the user row for the rest of the transaction.
pub(crate) async fn lock_user_id(
    txn: &DatabaseTransaction,
    oid: UserOid,
) -> Result<Option<i64>, DbErr> {
    user_id(oid)
        .lock_exclusive()
        .into_tuple::<i64>()
        .one(txn)
        .await
}

/// [`user_id_by_oid`] for an enabled account.
pub(crate) async fn enabled_user_id<C: ConnectionTrait>(
    db: &C,
    oid: UserOid,
) -> Result<Option<i64>, DbErr> {
    user_id(oid)
        .filter(user::Column::Enabled.eq(true))
        .into_tuple::<i64>()
        .one(db)
        .await
}

fn user_id(oid: UserOid) -> sea_orm::Select<user::Entity> {
    user::Entity::find()
        .select_only()
        .column(user::Column::Id)
        .filter(user::Column::Oid.eq(Uuid::from(oid)))
}

/// Current optimistic-lock token of a user row.
pub(crate) async fn user_version<C: ConnectionTrait>(db: &C, user_id: i64) -> Result<Uuid, DbErr> {
    user::Entity::find_by_id(user_id)
        .select_only()
        .column(user::Column::Version)
        .into_tuple::<Uuid>()
        .one(db)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound("user is missing".to_owned()))
}

/// User row id of a human actor, recorded as the granter of new bindings.
pub(crate) async fn actor_user_id<C: ConnectionTrait>(
    db: &C,
    authority: &ManagementAuthority,
) -> Result<Option<i64>, DbErr> {
    match authority.actor.principal.as_user() {
        Some((actor, _)) => user_id_by_oid(db, actor).await,
        None => Ok(None),
    }
}

/// Internal row id of an enabled built-in group.
pub(crate) async fn built_in_group_id<C: ConnectionTrait>(
    db: &C,
    group_oid: GroupOid,
) -> Result<Option<i64>, DbErr> {
    user_group::Entity::find()
        .select_only()
        .column(user_group::Column::Id)
        .filter(user_group::Column::Oid.eq(group_oid.as_uuid()))
        .filter(user_group::Column::BuiltIn.eq(true))
        .filter(user_group::Column::Enabled.eq(true))
        .into_tuple::<i64>()
        .one(db)
        .await
}
