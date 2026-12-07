//! Local operator bootstrap of an owner group membership.
//!
//! There is no HTTP or GraphQL entry point here. The first installation creates
//! its owner membership through [`crate::database::repository::install`]; this
//! module supports deliberate operator recovery through the same unified group
//! membership model used at installation.

use identity_application::{
    error::{AppError, codes::authorization},
    setting::InstallationSettings,
};
use identity_domain::audit::{
    AuditAction, AuditActor, AuditCorrelation, AuditField, AuditRecord, AuditRef, AuditTargetKind,
};
use identity_domain::{
    authorization::{GrantReason, RequestId},
    rbac::{GroupMembershipOid, GroupOid, OWNER_PRESET},
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait,
    QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use crate::database::{
    audit,
    entity::{group_membership, user, user_group},
};

use super::repository::{
    self, authorization_graph, authorization_lifecycle, shared::available_user,
};

#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(db.system = "postgresql", db.operation = "bootstrap_owner")
)]
pub async fn bootstrap_owner(
    db: &DatabaseConnection,
    user: UserOid,
    reason: GrantReason,
    request_id: RequestId,
) -> Result<Uuid, AppError> {
    let transaction = db.begin().await.map_err(AppError::internal)?;
    authorization_lifecycle::lock_owner_lifecycle(&transaction)
        .await
        .map_err(AppError::internal)?;
    let installed =
        repository::setting::read_section::<InstallationSettings, _>(&transaction).await?;
    if !installed.initialized {
        return Err(authorization::error::InvalidTarget::new().into_error());
    }
    let Some(user_id) = authorization_graph::user_id_by_oid(&transaction, user)
        .await
        .map_err(AppError::internal)?
    else {
        return Err(authorization::error::InvalidTarget::new().into_error());
    };
    let target_version = authorization_graph::user_version(&transaction, user_id)
        .await
        .map_err(AppError::internal)?;

    // Capability-based guard: a local bootstrap is only for recovering an
    // instance with no remaining usable full-capability user. Group membership
    // count, display names and role keys never decide this.
    let snapshot =
        authorization_lifecycle::recoverable_authorization_snapshot_in_txn(&transaction, user)
            .await
            .map_err(AppError::internal)?;
    if snapshot.target_is_active_owner || snapshot.other_active_owner_count > 0 {
        return Err(authorization::error::VersionConflict::new(target_version).into_error());
    }

    let owner_group_id = built_in_group_id(&transaction, OWNER_PRESET.group_oid)
        .await
        .map_err(AppError::internal)?
        .ok_or_else(|| {
            authorization::error::RbacPolicyUnavailable.with_source(DbErr::Custom(
                "a trusted built-in group is missing; run the RBAC seed first".to_owned(),
            ))
        })?;

    let membership_oid = GroupMembershipOid::new();
    let eligible = user::Entity::find_by_id(user_id)
        .filter(available_user())
        .filter(Expr::exists(
            authorization_lifecycle::sign_in_credentials(user_id).into_query(),
        ))
        .lock_exclusive()
        .one(&transaction)
        .await
        .map_err(AppError::internal)?;
    if eligible.is_none() {
        return Err(authorization::error::InvalidTarget::new().into_error());
    }
    group_membership::ActiveModel {
        oid: Set(membership_oid.0),
        group_id: Set(owner_group_id),
        user_id: Set(user_id),
        granted_by_user_id: Set(None),
        reason: Set(reason.as_str().to_owned()),
        enabled: Set(true),
        version: Set(Uuid::new_v4()),
        created_at: Set(Timestamp::now().into()),
        ..Default::default()
    }
    .insert(&transaction)
    .await
    .map_err(AppError::internal)?;
    authorization_lifecycle::renew_user_version_in_txn(&transaction, user_id)
        .await
        .map_err(AppError::internal)?;
    record_owner_membership_audit(&transaction, user, Some(&request_id)).await?;
    transaction.commit().await.map_err(AppError::internal)?;
    Ok(membership_oid.0)
}

pub(crate) async fn built_in_group_id(
    transaction: &DatabaseTransaction,
    group_oid: GroupOid,
) -> Result<Option<i64>, DbErr> {
    user_group::Entity::find()
        .select_only()
        .column(user_group::Column::Id)
        .filter(user_group::Column::Oid.eq(group_oid.0))
        .filter(user_group::Column::BuiltIn.eq(true))
        .filter(user_group::Column::Enabled.eq(true))
        .into_tuple::<i64>()
        .one(transaction)
        .await
}

/// Records the system adding `user` to the built-in owner group.
pub(crate) async fn record_owner_membership_audit(
    transaction: &DatabaseTransaction,
    user: UserOid,
    request_id: Option<&RequestId>,
) -> Result<(), AppError> {
    let mut record = AuditRecord::success(AuditAction::GroupMemberAdd, OWNER_PRESET.group_oid.0);
    if let Some(request_id) = request_id {
        record.correlation = Some(AuditCorrelation {
            request_id: Some(request_id.as_str().to_owned()),
            trace_id: None,
        });
    }
    audit::record(
        transaction,
        record.actor(AuditActor::system()).with_changes(|changes| {
            changes.delta(
                AuditField::Members,
                &[AuditRef::new(AuditTargetKind::User, user.as_uuid(), None)],
                &[] as &[AuditRef],
            );
        }),
    )
    .await
    .map_err(AppError::internal)
}
