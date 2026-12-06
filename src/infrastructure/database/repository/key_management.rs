//! Transactional persistence for instance key management.
//!
//! Reads project key rows into metadata and drop the key material right away.
//! Writes re-check live management authority, take the same advisory lock as
//! scheduled rotation, re-check the key's lifecycle state under a row lock and
//! append the semantic audit record before committing.

use crate::database::timestamp::{DbTimestamp, ToDb};
use identity_domain::audit::{AuditAction, AuditRecord};
use std::collections::HashMap;

use async_trait::async_trait;
use identity_application::key::management::{
    CreateKeyTransaction, KeyManagementRepository, KeyManagementRepositoryError, KeyRotationResult,
    ManagedKeyFilter, ManagedKeyPageData, ManagedKeyQuery, ManagedKeyRecord, ManagedKeyStatus,
    ManagedKeyUse, RevokeKeyTransaction, RotateKeyTransaction,
};
use identity_domain::{
    authorization::ManagementScope,
    key::{JwkAlgorithm, Key, KeyOid, KeyType, SymmetricKeyAlgorithm},
    pagination::{PageItem, TimestampOidKey},
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait, FromQueryResult,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use super::{
    key::to_domain,
    key_rotation::{
        KEY_ROTATION_LOCK, KeyLifecycleRow, insert_key, insert_successor, select_key_lifecycle,
    },
    keyset::{KeysetOrder, KeysetRows, KeysetSelect},
    management_authority::{append_guarded_audit, recheck_authority},
};
use crate::database::{
    entity::{
        key::{Column as KeyColumn, Entity as KeyEntity},
        key_jwk::{Column as KeyJwkColumn, Entity as KeyJwkEntity},
    },
    query::{advisory_transaction_lock, json_text},
};

pub struct KeyManagementRepositoryImpl {
    db: DatabaseConnection,
}

impl KeyManagementRepositoryImpl {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> KeyManagementRepositoryError {
    KeyManagementRepositoryError::Storage(Box::new(error))
}

#[derive(FromQueryResult)]
struct KeyMetadataRow {
    oid: Uuid,
    r#type: String,
    rotated_from_oid: Option<Uuid>,
    expires_at: DbTimestamp,
    rotated_at: Option<DbTimestamp>,
    revoked_at: Option<DbTimestamp>,
    created_at: DbTimestamp,
    algorithm: Option<String>,
    has_certificate: bool,
}

fn select_key_metadata() -> sea_orm::Select<KeyEntity> {
    KeyEntity::find()
        .select_only()
        .columns([
            KeyColumn::Oid,
            KeyColumn::Type,
            KeyColumn::RotatedFromOid,
            KeyColumn::ExpiresAt,
            KeyColumn::RotatedAt,
            KeyColumn::RevokedAt,
            KeyColumn::CreatedAt,
        ])
        .expr_as(
            json_text((KeyEntity, KeyColumn::Data), "algorithm"),
            "algorithm",
        )
        .expr_as(
            json_text((KeyEntity, KeyColumn::Data), "certificate").is_not_null(),
            "has_certificate",
        )
}

fn lifecycle_status(row: &KeyLifecycleRow, now: Timestamp) -> ManagedKeyStatus {
    ManagedKeyStatus::of(
        now,
        Some(row.expires_at.instant()),
        row.rotated_at.map(|value| value.instant()),
        row.revoked_at.map(|value| value.instant()),
    )
}

fn symmetric_algorithm_name(algorithm: SymmetricKeyAlgorithm) -> &'static str {
    match algorithm {
        SymmetricKeyAlgorithm::Aes256Gcm => "AES-256-GCM",
        SymmetricKeyAlgorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
    }
}

/// Builds metadata for `rows`, loading the JWK bindings of signing keys.
/// Key material never leaves the database: only `algorithm` and
/// `certificate IS NOT NULL` are projected.
async fn records<C: ConnectionTrait>(
    db: &C,
    rows: Vec<KeyMetadataRow>,
) -> Result<Vec<ManagedKeyRecord>, KeyManagementRepositoryError> {
    let oids = rows.iter().map(|row| row.oid).collect::<Vec<_>>();
    let mut bindings: HashMap<Uuid, Vec<(String, Uuid)>> = HashMap::new();
    if !oids.is_empty() {
        let jwks = KeyJwkEntity::find()
            .filter(KeyJwkColumn::KeyOid.is_in(oids))
            .order_by_asc(KeyJwkColumn::Algorithm)
            .order_by_asc(KeyJwkColumn::Oid)
            .all(db)
            .await
            .map_err(storage)?;
        for row in jwks {
            bindings
                .entry(row.key_oid)
                .or_default()
                .push((row.algorithm, row.oid));
        }
    }

    rows.into_iter()
        .map(|row| {
            let key_type = row.r#type.parse::<KeyType>().map_err(storage)?;
            let key_use = ManagedKeyUse::from_key_type(&key_type);
            let (algorithms, key_ids, has_certificate) = match key_type {
                KeyType::Symmetric => {
                    let algorithm = match row.algorithm {
                        Some(raw) => serde_json::from_value::<SymmetricKeyAlgorithm>(
                            serde_json::Value::String(raw),
                        )
                        .map_err(storage)?,
                        None => SymmetricKeyAlgorithm::XChaCha20Poly1305,
                    };
                    (
                        vec![symmetric_algorithm_name(algorithm).to_owned()],
                        Vec::new(),
                        false,
                    )
                }
                KeyType::Asymmetric => {
                    let mut bound = bindings.remove(&row.oid).unwrap_or_default();
                    // Signing bindings first: they identify the key in tokens.
                    bound.sort_by_key(|(algorithm, oid)| {
                        let signing = matches!(
                            algorithm.parse::<JwkAlgorithm>(),
                            Ok(JwkAlgorithm::Signing(_))
                        );
                        (!signing, algorithm.clone(), *oid)
                    });
                    let mut algorithms = Vec::new();
                    for (algorithm, _) in &bound {
                        if !algorithms.contains(algorithm) {
                            algorithms.push(algorithm.clone());
                        }
                    }
                    let key_ids = bound
                        .iter()
                        .map(|(_, oid)| identity_domain::openid_connect::identifier::key_id(*oid))
                        .collect();
                    (algorithms, key_ids, row.has_certificate)
                }
            };
            Ok(ManagedKeyRecord {
                oid: KeyOid(row.oid),
                key_use,
                algorithms,
                key_ids,
                has_certificate,
                rotated_from: row.rotated_from_oid.map(KeyOid),
                created_at: row.created_at.instant(),
                expires_at: Some(row.expires_at.instant()),
                rotated_at: row.rotated_at.map(|value| value.instant()),
                revoked_at: row.revoked_at.map(|value| value.instant()),
            })
        })
        .collect()
}

async fn find_record<C: ConnectionTrait>(
    db: &C,
    oid: Uuid,
) -> Result<ManagedKeyRecord, KeyManagementRepositoryError> {
    let row = select_key_metadata()
        .filter(KeyColumn::Oid.eq(oid))
        .into_model::<KeyMetadataRow>()
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(KeyManagementRepositoryError::NotFound)?;
    records(db, vec![row])
        .await?
        .pop()
        .ok_or(KeyManagementRepositoryError::NotFound)
}

fn status_condition(status: ManagedKeyStatus, now: Timestamp) -> Condition {
    let now = now.to_db();
    match status {
        ManagedKeyStatus::Revoked => Condition::all().add(KeyColumn::RevokedAt.is_not_null()),
        ManagedKeyStatus::Expired => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.lte(now)),
        ManagedKeyStatus::Retired => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.gt(now))
            .add(KeyColumn::RotatedAt.is_not_null()),
        ManagedKeyStatus::Active => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.gt(now))
            .add(KeyColumn::RotatedAt.is_null()),
    }
}

/// Locks one key row for a lifecycle change without loading key material.
async fn lock_key<C: ConnectionTrait>(
    txn: &C,
    oid: KeyOid,
) -> Result<KeyLifecycleRow, KeyManagementRepositoryError> {
    select_key_lifecycle()
        .filter(KeyColumn::Oid.eq(Uuid::from(oid)))
        .lock_exclusive()
        .into_model::<KeyLifecycleRow>()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(KeyManagementRepositoryError::NotFound)
}

fn filter_condition(filter: &ManagedKeyFilter, now: Timestamp) -> Condition {
    let mut condition = Condition::all();
    if let Some(key_use) = filter.key_use {
        condition = condition.add(KeyColumn::Type.eq(key_use.key_type().to_string()));
    }
    if !filter.statuses.is_empty() {
        let mut any = Condition::any();
        for status in &filter.statuses {
            any = any.add(status_condition(*status, now));
        }
        condition = condition.add(any);
    }
    condition
}

#[async_trait]
impl KeyManagementRepository for KeyManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "count_managed_keys"))]
    async fn count(
        &self,
        filter: ManagedKeyFilter,
        now: Timestamp,
    ) -> Result<u64, KeyManagementRepositoryError> {
        KeyEntity::find()
            .select_only()
            .column(KeyColumn::Id)
            .filter(filter_condition(&filter, now))
            .count(&self.db)
            .await
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_managed_keys"))]
    async fn list(
        &self,
        query: ManagedKeyQuery,
    ) -> Result<ManagedKeyPageData, KeyManagementRepositoryError> {
        let order = KeysetOrder::new(
            (KeyEntity, KeyColumn::CreatedAt),
            (KeyEntity, KeyColumn::Oid),
            true,
        );
        let rows = select_key_metadata()
            .filter(filter_condition(&query.filter, query.now))
            .keyset(&order, &query.window)
            .map_err(storage)?
            .into_model::<KeyMetadataRow>()
            .all(&self.db)
            .await
            .map_err(storage)?;
        let (rows, bounds) = KeysetRows::from_fetched(&query.window, rows).take();
        let items = records(&self.db, rows)
            .await?
            .into_iter()
            .map(|item| PageItem {
                cursor: TimestampOidKey {
                    at: item.created_at,
                    oid: Uuid::from(item.oid),
                },
                item,
            })
            .collect();
        Ok(bounds.into_page(items))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_managed_key"))]
    async fn find(
        &self,
        oid: KeyOid,
    ) -> Result<Option<ManagedKeyRecord>, KeyManagementRepositoryError> {
        match find_record(&self.db, Uuid::from(oid)).await {
            Ok(record) => Ok(Some(record)),
            Err(KeyManagementRepositoryError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_key_material"))]
    async fn find_material(
        &self,
        oid: KeyOid,
    ) -> Result<Option<Key>, KeyManagementRepositoryError> {
        KeyEntity::find()
            .filter(KeyColumn::Oid.eq(Uuid::from(oid)))
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(|model| to_domain(model).map_err(storage))
            .transpose()
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "rotate_key"))]
    async fn rotate(
        &self,
        transaction: RotateKeyTransaction,
    ) -> Result<KeyRotationResult, KeyManagementRepositoryError> {
        let RotateKeyTransaction {
            authority,
            key_oid,
            material,
            revoke_previous,
            now,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::KeysWrite, None).await?;
        if revoke_previous {
            recheck_authority(&txn, &authority, ManagementScope::KeysRevoke, None).await?;
        }
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;
        let previous = lock_key(&txn, key_oid).await?;
        if lifecycle_status(&previous, now) != ManagedKeyStatus::Active {
            return Err(KeyManagementRepositoryError::NotActive);
        }
        let key_type = previous.r#type.parse::<KeyType>().map_err(storage)?;
        let material_matches = material.data.key_type() == key_type
            && (key_type == KeyType::Asymmetric || material.jwks.is_empty());
        if !material_matches {
            return Err(storage(sea_orm::DbErr::Custom(
                "rotation material does not match the key type".to_owned(),
            )));
        }
        let successor_oid = insert_successor(&txn, &previous, material, now)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &authority,
            AuditRecord::success(AuditAction::KeyRotate, previous.oid),
        )
        .await?;
        if revoke_previous {
            KeyEntity::update_many()
                .col_expr(KeyColumn::RevokedAt, Expr::value(Some(now.to_db())))
                .col_expr(KeyColumn::UpdatedAt, Expr::value(Some(now.to_db())))
                .filter(KeyColumn::Id.eq(previous.id))
                .exec(&txn)
                .await
                .map_err(storage)?;
            append_guarded_audit(
                &txn,
                &authority,
                AuditRecord::success(AuditAction::KeyRevoke, previous.oid),
            )
            .await?;
        }
        let previous_record = find_record(&txn, previous.oid).await?;
        let successor = find_record(&txn, successor_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(KeyRotationResult {
            previous: previous_record,
            successor,
        })
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "create_key"))]
    async fn create(
        &self,
        transaction: CreateKeyTransaction,
    ) -> Result<ManagedKeyRecord, KeyManagementRepositoryError> {
        let CreateKeyTransaction {
            authority,
            data,
            jwks,
            now,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::KeysWrite, None).await?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;
        let key_type = data.key_type().to_string();
        let oid = insert_key(&txn, &key_type, data, jwks, None, now)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &authority,
            AuditRecord::success(AuditAction::KeyCreate, oid),
        )
        .await?;
        let record = find_record(&txn, oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "revoke_key"))]
    async fn revoke(
        &self,
        transaction: RevokeKeyTransaction,
    ) -> Result<ManagedKeyRecord, KeyManagementRepositoryError> {
        let RevokeKeyTransaction {
            authority,
            key_oid,
            now,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::KeysRevoke, None).await?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;
        let current = lock_key(&txn, key_oid).await?;
        match lifecycle_status(&current, now) {
            ManagedKeyStatus::Revoked => return Err(KeyManagementRepositoryError::AlreadyRevoked),
            // Every use keeps at least one active key.
            ManagedKeyStatus::Active => {
                let others = KeyEntity::find()
                    .select_only()
                    .column(KeyColumn::Id)
                    .filter(KeyColumn::Type.eq(current.r#type.clone()))
                    .filter(KeyColumn::Id.ne(current.id))
                    .filter(status_condition(ManagedKeyStatus::Active, now))
                    .count(&txn)
                    .await
                    .map_err(storage)?;
                if others == 0 {
                    return Err(KeyManagementRepositoryError::LastActiveKey);
                }
            }
            ManagedKeyStatus::Retired | ManagedKeyStatus::Expired => {}
        }
        KeyEntity::update_many()
            .col_expr(KeyColumn::RevokedAt, Expr::value(Some(now.to_db())))
            .col_expr(KeyColumn::UpdatedAt, Expr::value(Some(now.to_db())))
            .filter(KeyColumn::Id.eq(current.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &authority,
            AuditRecord::success(AuditAction::KeyRevoke, current.oid),
        )
        .await?;
        let record = find_record(&txn, current.oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use identity_application::key::management::{KeyManagementRepository, ManagedKeyUse};
    use identity_domain::key::KeyOid;
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, Value};
    use uuid::Uuid;

    use super::KeyManagementRepositoryImpl;
    use crate::database::{entity::key_jwk, timestamp::ToDb};

    #[tokio::test]
    async fn find_projects_key_metadata_without_fetching_raw_data_column() {
        let now = Timestamp::now();
        let sym_oid = Uuid::new_v4();
        let asym_oid = Uuid::new_v4();
        let jwk_oid = Uuid::new_v4();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[BTreeMap::from([
                ("oid", Value::from(sym_oid)),
                ("type", Value::from("symmetric")),
                ("rotated_from_oid", Value::Uuid(None)),
                ("expires_at", Value::from(now.to_db())),
                ("rotated_at", Value::ChronoDateTimeUtc(None)),
                ("revoked_at", Value::ChronoDateTimeUtc(None)),
                ("created_at", Value::from(now.to_db())),
                ("algorithm", Value::from("aes256_gcm")),
                ("has_certificate", Value::from(false)),
            ])]])
            .append_query_results([Vec::<key_jwk::Model>::new()])
            .append_query_results([[BTreeMap::from([
                ("oid", Value::from(asym_oid)),
                ("type", Value::from("asymmetric")),
                ("rotated_from_oid", Value::Uuid(None)),
                ("expires_at", Value::from(now.to_db())),
                ("rotated_at", Value::ChronoDateTimeUtc(None)),
                ("revoked_at", Value::ChronoDateTimeUtc(None)),
                ("created_at", Value::from(now.to_db())),
                ("algorithm", Value::String(None)),
                ("has_certificate", Value::from(true)),
            ])]])
            .append_query_results([[key_jwk::Model {
                id: 1,
                oid: jwk_oid,
                key_oid: asym_oid,
                algorithm: "EdDSA".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            .into_connection();
        let repo = KeyManagementRepositoryImpl::new(db.clone());

        let sym = repo.find(KeyOid(sym_oid)).await.unwrap().unwrap();
        let asym = repo.find(KeyOid(asym_oid)).await.unwrap().unwrap();

        assert_eq!(sym.key_use, ManagedKeyUse::Encryption);
        assert_eq!(sym.algorithms, vec!["AES-256-GCM"]);
        assert!(!sym.has_certificate);

        assert_eq!(asym.key_use, ManagedKeyUse::Signing);
        assert_eq!(asym.algorithms, vec!["EdDSA"]);
        assert!(asym.has_certificate);

        let log = db.into_transaction_log();
        for index in [0, 2] {
            let sql = format!("{:?}", log[index]);
            assert!(sql.contains(r#"AS \"algorithm\""#), "{sql}");
            assert!(sql.contains(r#"AS \"has_certificate\""#), "{sql}");
            assert!(!sql.contains(r#"\"key\".\"data\","#), "{sql}");
            assert!(!sql.contains(r#"AS \"data\""#), "{sql}");
        }
    }
}
