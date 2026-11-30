//! System-performed changes to built-in definitions, shared by the seeds.
//!
//! Every change renews the row's change token, permanently withdraws the
//! authority issued under the previous definition and records a system audit
//! event in the caller's transaction.

use chrono::Utc;
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, sea_query::Expr};
use uuid::Uuid;

use crate::{
    application::error::AppError,
    database::{
        audit, client_authorization_boundary,
        entity::{client, role, user_group},
        repository::authorization_lifecycle::{AuthorityChange, withdraw_affected_users_in_txn},
    },
};

pub(super) async fn record_system_audit(
    transaction: &DatabaseTransaction,
    action: AuditAction,
    target: Uuid,
) -> Result<(), AppError> {
    audit::record(
        transaction,
        AuditRecord::success(action, target).actor(AuditActor::system()),
    )
    .await
    .map_err(AppError::internal)
}

macro_rules! renew_version {
    ($transaction:expr, $entity:ident, $id:expr) => {
        $entity::Entity::update_many()
            .col_expr($entity::Column::Version, Expr::value(Uuid::new_v4()))
            .col_expr(
                $entity::Column::UpdatedAt,
                Expr::value(Utc::now().fixed_offset()),
            )
            .filter($entity::Column::Id.eq($id))
            .exec($transaction)
            .await
            .map_err(AppError::internal)
    };
}

/// A system-managed client's authorization boundary changed.
pub(super) async fn record_client_change(
    transaction: &DatabaseTransaction,
    client_id: i64,
    client_oid: Uuid,
    action: AuditAction,
) -> Result<(), AppError> {
    renew_version!(transaction, client, client_id)?;
    client_authorization_boundary::withdraw_client_authorizations(transaction, client_id)
        .await
        .map_err(AppError::internal)?;
    record_system_audit(transaction, action, client_oid).await
}

/// A role's permission set changed.
pub(super) async fn record_role_permission_change(
    transaction: &DatabaseTransaction,
    role_id: i64,
    role_oid: Uuid,
) -> Result<(), AppError> {
    renew_version!(transaction, role, role_id)?;
    withdraw_affected_users_in_txn(transaction, AuthorityChange::Role(role_id))
        .await
        .map_err(AppError::internal)?;
    record_system_audit(transaction, AuditAction::RolePermissionUpdate, role_oid).await
}

/// A group's role set changed.
pub(super) async fn record_group_role_change(
    transaction: &DatabaseTransaction,
    group_id: i64,
    group_oid: Uuid,
) -> Result<(), AppError> {
    renew_version!(transaction, user_group, group_id)?;
    withdraw_affected_users_in_txn(transaction, AuthorityChange::Group(group_id))
        .await
        .map_err(AppError::internal)?;
    record_system_audit(transaction, AuditAction::GroupRoleUpdate, group_oid).await
}
