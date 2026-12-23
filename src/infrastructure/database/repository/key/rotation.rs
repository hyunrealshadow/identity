use std::collections::HashSet;

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    key::{
        GeneratedKeyJwk, JwaSigningAlgorithm, JwkAlgorithm, KEY_LIFETIME, KEY_ROTATION_AGE,
        KeyData, KeyOid, KeyType, KeyWithMaterial, RotationMaterial,
        repository::KeyRepositoryError,
    },
    secret::{Sealed, Stored},
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, FromQueryResult,
    QueryFilter, QuerySelect, Set, TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use super::{
    PgKeyRepository,
    codec::{encode_public_jwk, symmetric_use_condition},
    material::{insert_sealed_key, stored_keys},
};
use crate::database::{
    entity::{
        key::{Column as KeyColumn, Entity as KeyEntity},
        key_jwk,
    },
    query::{advisory_transaction_lock, json_text},
    repository::{audit, sql_support::begin_snapshot},
    timestamp::{DbTimestamp, ToDb},
};

#[derive(FromQueryResult)]
pub(super) struct KeyLifecycleRow {
    pub id: i64,
    pub oid: Uuid,
    pub r#type: String,
    pub expires_at: DbTimestamp,
    pub rotated_at: Option<DbTimestamp>,
    pub revoked_at: Option<DbTimestamp>,
    pub created_at: DbTimestamp,
    /// Of a symmetric key; it decides the key's use.
    pub algorithm: Option<String>,
}

pub(super) fn select_key_lifecycle() -> sea_orm::Select<KeyEntity> {
    KeyEntity::find()
        .select_only()
        .columns([
            KeyColumn::Id,
            KeyColumn::Oid,
            KeyColumn::Type,
            KeyColumn::ExpiresAt,
            KeyColumn::RotatedAt,
            KeyColumn::RevokedAt,
            KeyColumn::CreatedAt,
        ])
        .expr_as(
            json_text((KeyEntity, KeyColumn::Data), "algorithm"),
            "algorithm",
        )
}

/// Advisory lock serializing every key rotation and revocation.
pub(super) const KEY_ROTATION_LOCK: i64 = 684395120247316902;

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> KeyRepositoryError {
    KeyRepositoryError::Storage(Box::new(error))
}

impl PgKeyRepository {
    pub(super) async fn list_due_for_rotation_impl(
        &self,
        now: Timestamp,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let due = KeyEntity::find()
            .filter(KeyColumn::Type.is_in([
                KeyType::Asymmetric.to_string(),
                KeyType::Symmetric.to_string(),
            ]))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::RotatedAt.is_null())
            .filter(KeyColumn::CreatedAt.lte((now - KEY_ROTATION_AGE).to_db()))
            .all(&txn)
            .await
            .map_err(storage)?;
        let due = stored_keys(&txn, due).await?;
        txn.commit().await.map_err(storage)?;
        // The successor serves the same use.
        self.with_published_use(due).await
    }

    pub(super) async fn create_symmetric_if_absent_impl(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError> {
        let KeyData::Symmetric(symmetric) = data else {
            return Err(KeyRepositoryError::InvalidKeyType(
                data.key_type().to_string(),
            ));
        };
        let txn = self.db.begin().await.map_err(storage)?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;
        let existing = KeyEntity::find()
            .select_only()
            .column(KeyColumn::Id)
            .filter(symmetric_use_condition(symmetric.algorithm.key_use()))
            .filter(KeyColumn::RevokedAt.is_null())
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(storage)?;
        if existing.is_some() {
            return Ok(false);
        }
        insert_key(&txn, oid, data, Vec::new(), None, now)
            .await
            .map_err(storage)?;
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::KeyCreate, oid.as_uuid()).actor(AuditActor::system()),
        )
        .await
        .map_err(|e| KeyRepositoryError::AuditFailed(Box::new(e)))?;
        txn.commit().await.map_err(storage)?;
        Ok(true)
    }

    pub(super) async fn rotate_if_due_impl(
        &self,
        previous_oid: KeyOid,
        material: RotationMaterial,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;

        let previous = select_key_lifecycle()
            .filter(KeyColumn::Oid.eq(previous_oid.as_uuid()))
            .into_model::<KeyLifecycleRow>()
            .one(&txn)
            .await
            .map_err(storage)?;
        let Some(previous) = previous else {
            return Ok(false);
        };
        if (previous.r#type != KeyType::Asymmetric.to_string()
            && previous.r#type != KeyType::Symmetric.to_string())
            || material.data.key_type().to_string() != previous.r#type
            || (previous.r#type == KeyType::Symmetric.to_string() && !material.jwks.is_empty())
            || previous.revoked_at.is_some()
            || previous.rotated_at.is_some()
            || previous.created_at.instant() > now - KEY_ROTATION_AGE
        {
            return Ok(false);
        }

        insert_successor(&txn, &previous, material, now)
            .await
            .map_err(storage)?;
        // Scheduled rotation is Identity's own action, recorded like a manual one.
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::KeyRotate, previous.oid).actor(AuditActor::system()),
        )
        .await
        .map_err(|e| KeyRepositoryError::AuditFailed(Box::new(e)))?;
        txn.commit().await.map_err(storage)?;
        Ok(true)
    }
}

/// Store `material` as the successor of `previous` and retire `previous`, on
/// the caller's transaction. The caller holds the rotation lock and has
/// checked that `previous` is still in use.
pub(super) async fn insert_successor<C: ConnectionTrait>(
    txn: &C,
    previous: &KeyLifecycleRow,
    material: RotationMaterial,
    now: Timestamp,
) -> Result<Uuid, DbErr> {
    // The successor signs with exactly the algorithms its predecessor
    // published; its material was generated for them from the predecessor's
    // descriptor.
    let published = key_jwk::Entity::find()
        .filter(key_jwk::Column::KeyId.eq(previous.id))
        .all(txn)
        .await?
        .into_iter()
        .filter_map(|binding| binding.algorithm.parse::<JwaSigningAlgorithm>().ok())
        .collect::<HashSet<_>>();
    let offered = material
        .jwks
        .iter()
        .filter_map(|jwk| match jwk.algorithm {
            JwkAlgorithm::Signing(algorithm) => Some(algorithm),
            JwkAlgorithm::Encryption(_) => None,
        })
        .collect::<HashSet<_>>();
    if !published.is_empty() && offered != published {
        return Err(DbErr::Custom(
            "successor does not publish its predecessor's signing algorithms".to_owned(),
        ));
    }
    let next_oid = insert_key(
        txn,
        material.oid,
        &material.data,
        material.jwks,
        Some(previous.oid),
        now,
    )
    .await?;

    // Asymmetric predecessors remain available for signature verification.
    // Symmetric predecessors remain loaded even after expiry, to decrypt or to
    // convert the pseudonyms they made.
    let retiring_expiry = previous
        .expires_at
        .min((now + SignedDuration::from_hours(24 * 30)).into());
    KeyEntity::update_many()
        .col_expr(KeyColumn::RotatedAt, Expr::value(Some(now.to_db())))
        .col_expr(KeyColumn::ExpiresAt, Expr::value(retiring_expiry))
        .col_expr(KeyColumn::UpdatedAt, Expr::value(Some(now.to_db())))
        .filter(KeyColumn::Id.eq(previous.id))
        .exec(txn)
        .await?;
    Ok(next_oid)
}

/// Store one key, its sealed secret and its JWK bindings, each binding with
/// its own `kid`.
pub(crate) async fn insert_key<C: ConnectionTrait>(
    txn: &C,
    oid: KeyOid,
    data: &Sealed<KeyData>,
    jwks: Vec<GeneratedKeyJwk>,
    rotated_from: Option<Uuid>,
    now: Timestamp,
) -> Result<Uuid, DbErr> {
    let key_id =
        insert_sealed_key(txn, oid, data, Some(now + KEY_LIFETIME), rotated_from, now).await?;
    let oid = oid.as_uuid();
    for generated in jwks {
        let binding_oid = Uuid::new_v4();
        let mut jwk = generated.jwk;
        jwk.set_key_id(identity_domain::protocol::identifier::key_id(binding_oid));
        let jwk = encode_public_jwk(&jwk).map_err(|error| DbErr::Custom(error.to_string()))?;
        key_jwk::ActiveModel {
            oid: Set(binding_oid),
            key_id: Set(key_id),
            algorithm: Set(generated.algorithm.as_str().to_owned()),
            jwk: Set(jwk),
            created_at: Set(now.into()),
            updated_at: Set(None),
            ..Default::default()
        }
        .insert(txn)
        .await?;
    }
    Ok(oid)
}
