//! Recovery-code invariants shared by all credential mutations.
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditField, AuditRecord},
    user::{
        CredentialType, RecoveryCodeCredentialData, UserCredentialOid, UserOid,
        repository::UserCredentialRepositoryError,
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection,
    DatabaseTransaction, EntityTrait, JoinType, QueryFilter, QuerySelect, RelationTrait, Select,
    Set, TransactionTrait,
};
use uuid::Uuid;

use super::super::codec::{decode_recovery_code, encode_recovery_code};
use crate::database::{
    entity::{
        user::Column as UserColumn,
        user::Entity as UserEntity,
        user_credential::{
            self, Column as UserCredentialColumn, Entity as UserCredentialEntity,
            Relation as UserCredentialRelation,
        },
    },
    repository::audit,
    repository::{
        authorization::lifecycle::withdraw_user_authority_in_txn, shared::lock_user_credentials,
    },
    timestamp::ToDb,
};

#[cfg(test)]
mod tests;

fn active(user_id: i64, types: &[CredentialType]) -> Select<user_credential::Entity> {
    UserCredentialEntity::find()
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .filter(UserCredentialColumn::Type.is_in(types.iter().map(CredentialType::as_ref)))
        .filter(
            Condition::any()
                .add(UserCredentialColumn::ExpiresAt.is_null())
                .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
        )
}

pub(super) async fn has_active_mfa<C: ConnectionTrait>(
    connection: &C,
    user_id: i64,
) -> Result<bool, UserCredentialRepositoryError> {
    active(user_id, &[CredentialType::Otp, CredentialType::Passkey])
        .select_only()
        .column(UserCredentialColumn::Id)
        .into_tuple::<i64>()
        .one(connection)
        .await
        .map(|row| row.is_some())
        .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))
}

/// Caller must hold the account credential lock for the entire transaction.
/// Never overwrite a surviving batch or resurrect already consumed codes.
pub(super) async fn install_recovery_codes(
    txn: &DatabaseTransaction,
    user_id: i64,
    prepared: &[RecoveryCodeCredentialData],
) -> Result<(), UserCredentialRepositoryError> {
    let existing = active(user_id, &[CredentialType::RecoveryCode])
        .select_only()
        .column(UserCredentialColumn::Data)
        .into_tuple::<serde_json::Value>()
        .all(txn)
        .await
        .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))?
        .into_iter()
        .map(decode_recovery_code)
        .collect::<Result<Vec<_>, _>>()?;
    if !existing.is_empty() {
        if !prepared.is_empty()
            && existing
                .iter()
                .any(|stored| !prepared.iter().any(|code| code.is_same_stored_code(stored)))
        {
            return Err(UserCredentialRepositoryError::InvalidMfaEnrollment);
        }
        return Ok(());
    }
    if prepared.is_empty() {
        return Err(UserCredentialRepositoryError::InvalidMfaEnrollment);
    }
    UserCredentialEntity::delete_many()
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .filter(UserCredentialColumn::Type.eq(CredentialType::RecoveryCode.as_ref()))
        .exec(txn)
        .await
        .map_err(|error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error)))?;
    for code in prepared {
        user_credential::ActiveModel {
            oid: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            r#type: Set(CredentialType::RecoveryCode.to_string()),
            data: Set(encode_recovery_code(code)?),
            expires_at: Set(None),
            created_at: Set(Timestamp::now().into()),
            ..Default::default()
        }
        .insert(txn)
        .await
        .map_err(|error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error)))?;
    }
    Ok(())
}

/// Caller must hold the same account lock used for all MFA additions/removals.
pub(super) async fn clear_recovery_codes_without_mfa(
    txn: &DatabaseTransaction,
    user_id: i64,
) -> Result<(), UserCredentialRepositoryError> {
    if !has_active_mfa(txn, user_id).await? {
        UserCredentialEntity::delete_many()
            .filter(UserCredentialColumn::UserId.eq(user_id))
            .filter(UserCredentialColumn::Type.eq(CredentialType::RecoveryCode.as_ref()))
            .exec(txn)
            .await
            .map_err(|error| UserCredentialRepositoryError::DeleteFailed(Box::new(error)))?;
    }
    Ok(())
}

pub(super) async fn disable_totp(
    db: &DatabaseConnection,
    user_oid: UserOid,
) -> Result<bool, UserCredentialRepositoryError> {
    let failure = |error| UserCredentialRepositoryError::DeleteFailed(Box::new(error));
    let txn = db.begin().await.map_err(failure)?;
    lock_user_credentials(&txn, user_oid)
        .await
        .map_err(failure)?;
    let user_id = UserEntity::find()
        .select_only()
        .column(UserColumn::Id)
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .into_tuple::<i64>()
        .one(&txn)
        .await
        .map_err(failure)?
        .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
    let deleted = UserCredentialEntity::delete_many()
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .filter(UserCredentialColumn::Type.eq(CredentialType::Otp.as_ref()))
        .exec(&txn)
        .await
        .map_err(failure)?
        .rows_affected
        > 0;
    if deleted {
        clear_recovery_codes_without_mfa(&txn, user_id).await?;
        withdraw_user_authority_in_txn(&txn, user_id)
            .await
            .map_err(failure)?;
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountTotpDisable, user_oid.as_uuid())
                .default_actor(AuditActor::user(user_oid.as_uuid()))
                .with_changes(|changes| {
                    changes.secret(AuditField::Totp);
                }),
        )
        .await
        .map_err(failure)?;
    }
    txn.commit().await.map_err(failure)?;
    Ok(deleted)
}

pub(super) async fn consume_recovery_code(
    db: &DatabaseConnection,
    credential: UserCredentialOid,
) -> Result<bool, UserCredentialRepositoryError> {
    let failure = |error| UserCredentialRepositoryError::DeleteFailed(Box::new(error));
    let txn = db.begin().await.map_err(failure)?;
    let owner = UserCredentialEntity::find()
        .select_only()
        .column(UserColumn::Oid)
        .join(JoinType::InnerJoin, UserCredentialRelation::User.def())
        .filter(UserCredentialColumn::Oid.eq(credential.as_uuid()))
        .filter(UserCredentialColumn::Type.eq(CredentialType::RecoveryCode.as_ref()))
        .into_tuple::<Uuid>()
        .one(&txn)
        .await
        .map_err(failure)?;
    let Some(owner) = owner else {
        txn.commit().await.map_err(failure)?;
        return Ok(false);
    };
    lock_user_credentials(&txn, UserOid::from_uuid(owner))
        .await
        .map_err(failure)?;
    let deleted = UserCredentialEntity::delete_many()
        .filter(UserCredentialColumn::Oid.eq(credential.as_uuid()))
        .filter(UserCredentialColumn::Type.eq(CredentialType::RecoveryCode.as_ref()))
        .filter(
            Condition::any()
                .add(UserCredentialColumn::ExpiresAt.is_null())
                .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
        )
        .exec(&txn)
        .await
        .map_err(failure)?
        .rows_affected
        == 1;
    txn.commit().await.map_err(failure)?;
    Ok(deleted)
}
