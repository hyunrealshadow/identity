//! Audit references for RBAC objects, read on the caller's transaction.

use std::collections::BTreeSet;

use identity_domain::{
    audit::{
        AuditAction, AuditActor, AuditCorrelation, AuditField, AuditRecord, AuditRef,
        AuditTargetKind,
    },
    authorization::{AuthorizationRepositoryError, OWNER_PRESET, RequestId},
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use crate::database::entity::{role, scope, user};

/// Audit references for scopes identified by row id, in code order.
pub(crate) async fn scope_refs(
    txn: &DatabaseTransaction,
    ids: &BTreeSet<i64>,
) -> Result<Vec<AuditRef>, AuthorizationRepositoryError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = scope::Entity::find()
        .select_only()
        .columns([scope::Column::Oid, scope::Column::Code])
        .filter(scope::Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(scope::Column::Code)
        .into_tuple::<(Uuid, String)>()
        .all(txn)
        .await
        .map_err(|error| AuthorizationRepositoryError::Storage(Box::new(error)))?;
    Ok(rows
        .into_iter()
        .map(|(oid, code)| AuditRef::new(AuditTargetKind::Scope, oid, code))
        .collect())
}

/// Audit references for roles identified by row id, in name order.
pub(crate) async fn role_refs(
    txn: &DatabaseTransaction,
    ids: &[i64],
) -> Result<Vec<AuditRef>, DbErr> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = role::Entity::find()
        .select_only()
        .columns([role::Column::Oid, role::Column::Name])
        .filter(role::Column::Id.is_in(ids.iter().copied()))
        .order_by_asc(role::Column::Name)
        .into_tuple::<(Uuid, String)>()
        .all(txn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(oid, name)| AuditRef::new(AuditTargetKind::Role, oid, name))
        .collect())
}

/// Audit reference for a user, with its current name.
pub(crate) async fn user_ref(txn: &DatabaseTransaction, oid: Uuid) -> Result<AuditRef, DbErr> {
    let name = user::Entity::find()
        .select_only()
        .column(user::Column::Name)
        .filter(user::Column::Oid.eq(oid))
        .into_tuple::<String>()
        .one(txn)
        .await?;
    Ok(AuditRef::new(AuditTargetKind::User, oid, name))
}

/// Records the system adding `user` to the built-in owner group.
pub(crate) async fn record_owner_membership_audit(
    txn: &DatabaseTransaction,
    user: UserOid,
    request_id: Option<&RequestId>,
) -> Result<(), DbErr> {
    let mut record = AuditRecord::success(
        AuditAction::GroupMemberAdd,
        OWNER_PRESET.group_oid.as_uuid(),
    );
    if let Some(request_id) = request_id {
        record.correlation = Some(AuditCorrelation {
            request_id: Some(request_id.as_str().to_owned()),
            trace_id: None,
        });
    }
    crate::database::repository::audit::record(
        txn,
        record.actor(AuditActor::system()).with_changes(|changes| {
            changes.delta(
                AuditField::Members,
                &[AuditRef::new(AuditTargetKind::User, user.as_uuid(), None)],
                &[] as &[AuditRef],
            );
        }),
    )
    .await
}
