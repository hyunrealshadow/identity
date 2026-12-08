//! System-performed changes to built-in definitions, shared by the seeds.
//!
//! Every change renews the row's change token and records a system audit event
//! in the caller's transaction.

use crate::database::timestamp::ToDb;
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use jiff::Timestamp;
use sea_orm::{ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, sea_query::Expr};
use uuid::Uuid;

use crate::{
    application::error::AppError,
    database::{
        client_authorization_boundary,
        entity::{client, role, user_group},
        repository::audit,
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
                Expr::value(Timestamp::now().to_db()),
            )
            .filter($entity::Column::Id.eq($id))
            .exec($transaction)
            .await
            .map_err(AppError::internal)
    };
}

/// A system-managed client changed. Scope changes apply to issued credentials
/// by themselves; any other change withdraws them.
pub(super) async fn record_client_change(
    transaction: &DatabaseTransaction,
    client_id: i64,
    client_oid: Uuid,
    action: AuditAction,
) -> Result<(), AppError> {
    let withdraws = action != AuditAction::ClientScopeUpdate;
    renew_version!(transaction, client, client_id)?;
    if withdraws {
        client_authorization_boundary::withdraw_client_authorizations(transaction, client_id)
            .await
            .map_err(AppError::internal)?;
    }
    record_system_audit(transaction, action, client_oid).await
}

/// A role's permission set changed.
pub(super) async fn record_role_permission_change(
    transaction: &DatabaseTransaction,
    role_id: i64,
    role_oid: Uuid,
) -> Result<(), AppError> {
    renew_version!(transaction, role, role_id)?;
    record_system_audit(transaction, AuditAction::RolePermissionUpdate, role_oid).await
}

/// A group's role set changed.
pub(super) async fn record_group_role_change(
    transaction: &DatabaseTransaction,
    group_id: i64,
    group_oid: Uuid,
) -> Result<(), AppError> {
    renew_version!(transaction, user_group, group_id)?;
    record_system_audit(transaction, AuditAction::GroupRoleUpdate, group_oid).await
}
