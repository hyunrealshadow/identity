use identity_application::key::asymmetric::KeyJwkGenerator;
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    key::{
        GeneratedKeyJwk, JwaSigningAlgorithm, KEY_LIFETIME, KEY_ROTATION_AGE, KeyData, KeyOid,
        KeyType, KeyWithMaterial, RotationMaterial, repository::KeyRepositoryError,
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, FromQueryResult,
    QueryFilter, QuerySelect, Set, TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use super::{
    PgKeyRepository,
    codec::{encode_key_data, encode_public_jwk, to_key_with_material},
};
use crate::{
    crypto::key_jwk::KeyJwkGeneratorImpl,
    database::{
        entity::{
            key,
            key::{Column as KeyColumn, Entity as KeyEntity},
            key_jwk,
        },
        query::advisory_transaction_lock,
        repository::audit,
        timestamp::{DbTimestamp, ToDb},
    },
};

#[derive(FromQueryResult)]
pub(super) struct KeyLifecycleRow {
    pub id: i32,
    pub oid: Uuid,
    pub r#type: String,
    pub expires_at: DbTimestamp,
    pub rotated_at: Option<DbTimestamp>,
    pub revoked_at: Option<DbTimestamp>,
    pub created_at: DbTimestamp,
}

pub(super) fn select_key_lifecycle() -> sea_orm::Select<KeyEntity> {
    KeyEntity::find().select_only().columns([
        KeyColumn::Id,
        KeyColumn::Oid,
        KeyColumn::Type,
        KeyColumn::ExpiresAt,
        KeyColumn::RotatedAt,
        KeyColumn::RevokedAt,
        KeyColumn::CreatedAt,
    ])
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
    ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
        let due = KeyEntity::find()
            .filter(KeyColumn::Type.is_in([
                KeyType::Asymmetric.to_string(),
                KeyType::Symmetric.to_string(),
            ]))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::RotatedAt.is_null())
            .filter(KeyColumn::CreatedAt.lte((now - KEY_ROTATION_AGE).to_db()))
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(to_key_with_material)
            .collect::<Result<Vec<_>, _>>()?;
        // The successor serves the same use.
        self.with_published_use(due).await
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
    // The successor signs with the algorithms its predecessor published. A key
    // that publishes none is not a signing key and keeps the material's own.
    let published = key_jwk::Entity::find()
        .filter(key_jwk::Column::KeyOid.eq(previous.oid))
        .all(txn)
        .await?
        .into_iter()
        .filter_map(|binding| binding.algorithm.parse::<JwaSigningAlgorithm>().ok())
        .collect::<Vec<_>>();
    let jwks = match (&material.data, published.is_empty()) {
        (KeyData::Asymmetric(data), false) => KeyJwkGeneratorImpl
            .generate_for(
                &data.private_key,
                "pending",
                data.certificate.as_deref(),
                &published,
            )
            .map_err(|error| DbErr::Custom(error.to_string()))?,
        _ => material.jwks,
    };
    let next_oid = insert_key(
        txn,
        &previous.r#type,
        material.data,
        jwks,
        Some(previous.oid),
        now,
    )
    .await?;

    // Asymmetric predecessors remain available for signature verification.
    // Symmetric predecessors remain loaded for decryption even after expiry.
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

/// Store one key and its JWK bindings, each binding with its own `kid`.
pub(super) async fn insert_key<C: ConnectionTrait>(
    txn: &C,
    key_type: &str,
    data: KeyData,
    jwks: Vec<GeneratedKeyJwk>,
    rotated_from: Option<Uuid>,
    now: Timestamp,
) -> Result<Uuid, DbErr> {
    let oid = Uuid::new_v4();
    let data = encode_key_data(&data).map_err(|error| DbErr::Custom(error.to_string()))?;
    key::ActiveModel {
        oid: Set(oid),
        r#type: Set(key_type.to_owned()),
        data: Set(data),
        expires_at: Set((now + KEY_LIFETIME).into()),
        revoked_at: Set(None),
        rotated_from_oid: Set(rotated_from),
        rotated_at: Set(None),
        created_at: Set(now.into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(txn)
    .await?;
    for generated in jwks {
        let binding_oid = Uuid::new_v4();
        let mut jwk = generated.jwk;
        jwk.set_key_id(identity_domain::protocol::identifier::key_id(binding_oid));
        let jwk = encode_public_jwk(&jwk).map_err(|error| DbErr::Custom(error.to_string()))?;
        key_jwk::ActiveModel {
            oid: Set(binding_oid),
            key_oid: Set(oid),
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
