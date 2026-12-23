//! Transactional persistence for instance key management.
//!
//! Reads project key rows into metadata and drop the key material right away.
//! Writes re-check live management authority, take the same advisory lock as
//! scheduled rotation, re-check the key's lifecycle state under a row lock and
//! append the semantic audit record before committing.

use std::collections::HashMap;

use identity_domain::{
    audit::{AuditAction, AuditRecord},
    authorization::ManagementScope,
    key::{
        CreateKeyTransaction, JwaSigningAlgorithm, JwkAlgorithm, KeyDescriptor, KeyFilter, KeyOid,
        KeyPageData, KeyQuery, KeyRotationResult, KeyStatus, KeyType, KeyUse, RevokeKeyTransaction,
        RotateKeyTransaction, SetDefaultSigningAlgorithmTransaction, SymmetricKeyAlgorithm,
        repository::KeyRepositoryError,
    },
    pagination::{PageItem, TimestampOidKey},
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, FromQueryResult, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, TransactionTrait,
    sea_query::{Expr, ExprTrait, Query},
};
use uuid::Uuid;

use super::{
    PgKeyRepository,
    codec::{parse_symmetric_algorithm_name, symmetric_algorithm_name, symmetric_use_condition},
    rotation::{
        KEY_ROTATION_LOCK, KeyLifecycleRow, insert_key, insert_successor, select_key_lifecycle,
    },
};
use crate::database::{
    entity::{
        key::{Column as KeyColumn, Entity as KeyEntity},
        key_jwk::{Column as KeyJwkColumn, Entity as KeyJwkEntity},
        setting::{Column as SettingColumn, Entity as SettingEntity},
    },
    query::{advisory_transaction_lock, json_text},
    repository::{
        authorization::authority_guard::{append_guarded_audit, recheck_authority},
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        setting::write_settings,
    },
    timestamp::{DbTimestamp, ToDb},
};

const DEFAULT_SIGNING_ALGORITHM_KEY: &str = "openid_connect.default_signing_algorithm";

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> KeyRepositoryError {
    KeyRepositoryError::Storage(Box::new(error))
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
    updated_at: Option<DbTimestamp>,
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
            KeyColumn::UpdatedAt,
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

/// The algorithm of a symmetric key row; rows without one use the default.
fn symmetric_algorithm(stored: Option<&str>) -> Result<SymmetricKeyAlgorithm, KeyRepositoryError> {
    stored.map_or(
        Ok(SymmetricKeyAlgorithm::XChaCha20Poly1305),
        parse_symmetric_algorithm_name,
    )
}

fn published_algorithms(bindings: &[(String, Uuid)]) -> Vec<JwkAlgorithm> {
    bindings
        .iter()
        .filter_map(|(algorithm, _)| algorithm.parse().ok())
        .collect()
}

fn lifecycle_status(row: &KeyLifecycleRow, now: Timestamp) -> KeyStatus {
    KeyStatus::of(
        now,
        Some(row.expires_at.instant()),
        row.rotated_at.map(|value| value.instant()),
        row.revoked_at.map(|value| value.instant()),
    )
}

/// A published binding with the OID of its key.
#[derive(FromQueryResult)]
struct BindingRow {
    key_oid: Uuid,
    algorithm: String,
    oid: Uuid,
}

/// Builds metadata for `rows`, loading the JWK bindings of asymmetric keys.
/// Key material never leaves the database: only `algorithm` and
/// `certificate IS NOT NULL` are projected.
async fn records<C: ConnectionTrait>(
    db: &C,
    rows: Vec<KeyMetadataRow>,
) -> Result<Vec<KeyDescriptor>, KeyRepositoryError> {
    let oids = rows.iter().map(|row| row.oid).collect::<Vec<_>>();
    let mut bindings: HashMap<Uuid, Vec<(String, Uuid)>> = HashMap::new();
    if !oids.is_empty() {
        let jwks = KeyJwkEntity::find()
            .select_only()
            .column_as(KeyColumn::Oid, "key_oid")
            .column(KeyJwkColumn::Algorithm)
            .column(KeyJwkColumn::Oid)
            .inner_join(KeyEntity)
            .filter(KeyColumn::Oid.is_in(oids))
            .order_by_asc(KeyJwkColumn::Algorithm)
            .order_by_asc(KeyJwkColumn::Oid)
            .into_model::<BindingRow>()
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
            let (key_use, algorithms, key_ids, has_certificate) = match key_type {
                KeyType::Symmetric => {
                    let algorithm = symmetric_algorithm(row.algorithm.as_deref())?;
                    (
                        algorithm.key_use(),
                        vec![symmetric_algorithm_name(algorithm).to_owned()],
                        Vec::new(),
                        false,
                    )
                }
                KeyType::Asymmetric => {
                    let mut bound = bindings.remove(&row.oid).unwrap_or_default();
                    let key_use = KeyUse::of_published(&published_algorithms(&bound));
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
                        .map(|(_, oid)| identity_domain::protocol::identifier::key_id(*oid))
                        .collect();
                    (key_use, algorithms, key_ids, row.has_certificate)
                }
            };
            Ok(KeyDescriptor {
                oid: KeyOid::from_uuid(row.oid),
                key_type,
                key_use,
                algorithms,
                key_ids,
                has_certificate,
                rotated_from: row.rotated_from_oid.map(KeyOid::from_uuid),
                created_at: row.created_at.instant(),
                expires_at: Some(row.expires_at.instant()),
                rotated_at: row.rotated_at.map(|value| value.instant()),
                revoked_at: row.revoked_at.map(|value| value.instant()),
                updated_at: row.updated_at.map(|value| value.instant()),
            })
        })
        .collect()
}

async fn find_record<C: ConnectionTrait>(
    db: &C,
    oid: Uuid,
) -> Result<KeyDescriptor, KeyRepositoryError> {
    let row = select_key_metadata()
        .filter(KeyColumn::Oid.eq(oid))
        .into_model::<KeyMetadataRow>()
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(KeyRepositoryError::NotFound)?;
    records(db, vec![row])
        .await?
        .pop()
        .ok_or(KeyRepositoryError::NotFound)
}

fn status_condition(status: KeyStatus, now: Timestamp) -> Condition {
    let now = now.to_db();
    match status {
        KeyStatus::Revoked => Condition::all().add(KeyColumn::RevokedAt.is_not_null()),
        KeyStatus::Expired => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.lte(now)),
        KeyStatus::Retired => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.gt(now))
            .add(KeyColumn::RotatedAt.is_not_null()),
        KeyStatus::Active => Condition::all()
            .add(KeyColumn::RevokedAt.is_null())
            .add(KeyColumn::ExpiresAt.gt(now))
            .add(KeyColumn::RotatedAt.is_null()),
    }
}

/// Locks one key row for a lifecycle change without loading key material.
async fn lock_key<C: ConnectionTrait>(
    txn: &C,
    oid: KeyOid,
) -> Result<KeyLifecycleRow, KeyRepositoryError> {
    select_key_lifecycle()
        .filter(KeyColumn::Oid.eq(oid.as_uuid()))
        .lock_exclusive()
        .into_model::<KeyLifecycleRow>()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(KeyRepositoryError::NotFound)
}

/// [`KeyUse::of`] as a condition on an asymmetric key row.
fn publishes_only_encryption() -> Condition {
    let bound = || {
        Query::select()
            .column(KeyJwkColumn::KeyId)
            .from(KeyJwkEntity)
            .to_owned()
    };
    let signing = bound()
        .and_where(
            KeyJwkColumn::Algorithm.is_in(
                JwaSigningAlgorithm::all()
                    .iter()
                    .map(|algorithm| algorithm.as_str()),
            ),
        )
        .to_owned();
    Condition::all()
        .add(KeyColumn::Id.in_subquery(bound()))
        .add(KeyColumn::Id.not_in_subquery(signing))
}

fn filter_condition(filter: &KeyFilter, now: Timestamp) -> Condition {
    let mut condition = Condition::all();
    if let Some(key_use) = filter.key_use {
        let asymmetric =
            || Condition::all().add(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()));
        condition = condition.add(match key_use {
            KeyUse::Signing => asymmetric().add(publishes_only_encryption().not()),
            KeyUse::RequestEncryption => asymmetric().add(publishes_only_encryption()),
            KeyUse::DataProtection | KeyUse::Pseudonymization => symmetric_use_condition(key_use),
        });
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

impl PgKeyRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "count_managed_keys"))]
    pub(super) async fn count_impl(
        &self,
        filter: KeyFilter,
        now: Timestamp,
    ) -> Result<u64, KeyRepositoryError> {
        KeyEntity::find()
            .select_only()
            .column(KeyColumn::Id)
            .filter(filter_condition(&filter, now))
            .count(&self.db)
            .await
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_managed_keys"))]
    pub(super) async fn list_impl(
        &self,
        query: KeyQuery,
    ) -> Result<KeyPageData, KeyRepositoryError> {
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
                    oid: item.oid.as_uuid(),
                },
                item,
            })
            .collect();
        Ok(bounds.into_page(items))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_managed_key"))]
    pub(super) async fn find_impl(
        &self,
        oid: KeyOid,
    ) -> Result<Option<KeyDescriptor>, KeyRepositoryError> {
        match find_record(&self.db, oid.as_uuid()).await {
            Ok(record) => Ok(Some(record)),
            Err(KeyRepositoryError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "rotate_key"))]
    pub(super) async fn rotate_impl(
        &self,
        transaction: RotateKeyTransaction,
    ) -> Result<KeyRotationResult, KeyRepositoryError> {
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
        if lifecycle_status(&previous, now) != KeyStatus::Active {
            return Err(KeyRepositoryError::NotActive);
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
    pub(super) async fn create_managed_impl(
        &self,
        transaction: CreateKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError> {
        let CreateKeyTransaction {
            authority,
            oid,
            data,
            jwks,
            set_as_default,
            now,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::KeysWrite, None).await?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;
        let adds_signing_key = jwks
            .iter()
            .any(|jwk| matches!(jwk.algorithm, JwkAlgorithm::Signing(_)));
        // Read before the insert, so the new key cannot take part in it.
        let new_default = match set_as_default {
            Some(algorithm) => Some(algorithm),
            None if adds_signing_key => implicit_signing_algorithm(&txn, now).await?,
            None => None,
        };
        let oid = insert_key(&txn, oid, &data, jwks, None, now)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &authority,
            AuditRecord::success(AuditAction::KeyCreate, oid),
        )
        .await?;
        if let Some(algorithm) = new_default {
            write_default_signing_algorithm(&txn, algorithm).await?;
            append_guarded_audit(
                &txn,
                &authority,
                AuditRecord::success(AuditAction::SettingProtocolUpdate, Uuid::nil()),
            )
            .await?;
        }
        let record = find_record(&txn, oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "set_default_signing_algorithm"))]
    pub(super) async fn set_default_signing_algorithm_impl(
        &self,
        transaction: SetDefaultSigningAlgorithmTransaction,
    ) -> Result<JwaSigningAlgorithm, KeyRepositoryError> {
        let SetDefaultSigningAlgorithmTransaction {
            authority,
            algorithm,
            now,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::KeysWrite, None).await?;
        txn.execute(&advisory_transaction_lock(KEY_ROTATION_LOCK))
            .await
            .map_err(storage)?;

        let active_ids: Vec<i64> = KeyEntity::find()
            .select_only()
            .column(KeyColumn::Id)
            .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
            .filter(status_condition(KeyStatus::Active, now))
            .into_tuple::<i64>()
            .all(&txn)
            .await
            .map_err(storage)?;
        let has_active_key = if active_ids.is_empty() {
            false
        } else {
            KeyJwkEntity::find()
                .filter(KeyJwkColumn::KeyId.is_in(active_ids))
                .filter(KeyJwkColumn::Algorithm.eq(algorithm.as_str()))
                .count(&txn)
                .await
                .map_err(storage)?
                > 0
        };
        if !has_active_key {
            return Err(KeyRepositoryError::NoActiveKeyForAlgorithm(algorithm));
        }

        write_default_signing_algorithm(&txn, algorithm).await?;
        append_guarded_audit(
            &txn,
            &authority,
            AuditRecord::success(AuditAction::SettingProtocolUpdate, Uuid::nil()),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(algorithm)
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "revoke_key"))]
    pub(super) async fn revoke_managed_impl(
        &self,
        transaction: RevokeKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError> {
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
            KeyStatus::Revoked => return Err(KeyRepositoryError::AlreadyRevoked),
            // Every use but request encryption keeps at least one active key.
            KeyStatus::Active => ensure_another_active_key_remains(&txn, &current, now).await?,
            KeyStatus::Retired | KeyStatus::Expired => {}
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

async fn ensure_another_active_key_remains<C: ConnectionTrait>(
    txn: &C,
    current: &KeyLifecycleRow,
    now: Timestamp,
) -> Result<(), KeyRepositoryError> {
    if current.r#type == KeyType::Asymmetric.to_string() {
        let current_jwks = KeyJwkEntity::find()
            .filter(KeyJwkColumn::KeyId.eq(current.id))
            .all(txn)
            .await
            .map_err(storage)?;
        let is_signing = current_jwks.iter().any(|row| {
            matches!(
                row.algorithm.parse::<JwkAlgorithm>(),
                Ok(JwkAlgorithm::Signing(_))
            )
        });
        if is_signing {
            let other_ids: Vec<i64> = KeyEntity::find()
                .select_only()
                .column(KeyColumn::Id)
                .filter(KeyColumn::Type.eq(current.r#type.clone()))
                .filter(KeyColumn::Id.ne(current.id))
                .filter(status_condition(KeyStatus::Active, now))
                .into_tuple::<i64>()
                .all(txn)
                .await
                .map_err(storage)?;
            let other_jwks = if other_ids.is_empty() {
                Vec::new()
            } else {
                KeyJwkEntity::find()
                    .filter(KeyJwkColumn::KeyId.is_in(other_ids))
                    .all(txn)
                    .await
                    .map_err(storage)?
            };
            let has_other_signing = other_jwks.iter().any(|row| {
                matches!(
                    row.algorithm.parse::<JwkAlgorithm>(),
                    Ok(JwkAlgorithm::Signing(_))
                )
            });
            if !has_other_signing {
                return Err(KeyRepositoryError::LastActiveKey);
            }
            if let Some(setting_row) = SettingEntity::find()
                .filter(SettingColumn::Key.eq(DEFAULT_SIGNING_ALGORITHM_KEY))
                .one(txn)
                .await
                .map_err(storage)?
                && let Some(default_alg) = setting_row
                    .value
                    .as_str()
                    .and_then(|raw| raw.parse::<JwaSigningAlgorithm>().ok())
                && current_jwks.iter().any(|row| {
                    row.algorithm.parse::<JwkAlgorithm>() == Ok(JwkAlgorithm::Signing(default_alg))
                })
                && !other_jwks.iter().any(|row| {
                    row.algorithm.parse::<JwkAlgorithm>() == Ok(JwkAlgorithm::Signing(default_alg))
                })
            {
                return Err(KeyRepositoryError::DefaultSigningAlgorithmLastKey(
                    default_alg,
                ));
            }
        }
    } else {
        let algorithm = symmetric_algorithm(current.algorithm.as_deref())?;
        let others = KeyEntity::find()
            .select_only()
            .column(KeyColumn::Id)
            .filter(symmetric_use_condition(algorithm.key_use()))
            .filter(KeyColumn::Id.ne(current.id))
            .filter(status_condition(KeyStatus::Active, now))
            .count(txn)
            .await
            .map_err(storage)?;
        if others == 0 {
            return Err(KeyRepositoryError::LastActiveKey);
        }
    }
    Ok(())
}

/// The algorithm signing by default only because no default is stored.
///
/// The key ring then uses the most recommended algorithm with an active key, so
/// adding a key could silently change what every client receives. Storing the
/// algorithm in use keeps it until an administrator chooses another.
async fn implicit_signing_algorithm<C: ConnectionTrait>(
    txn: &C,
    now: Timestamp,
) -> Result<Option<JwaSigningAlgorithm>, KeyRepositoryError> {
    let stored = SettingEntity::find()
        .filter(SettingColumn::Key.eq(DEFAULT_SIGNING_ALGORITHM_KEY))
        .one(txn)
        .await
        .map_err(storage)?;
    if stored.is_some_and(|row| row.value != serde_json::Value::Null) {
        return Ok(None);
    }
    let active = KeyEntity::find()
        .select_only()
        .column(KeyColumn::Id)
        .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
        .filter(status_condition(KeyStatus::Active, now))
        .into_query();
    let algorithms: Vec<String> = KeyJwkEntity::find()
        .select_only()
        .column(KeyJwkColumn::Algorithm)
        .filter(KeyJwkColumn::KeyId.in_subquery(active))
        .into_tuple()
        .all(txn)
        .await
        .map_err(storage)?;
    Ok(algorithms
        .iter()
        .filter_map(|algorithm| match algorithm.parse() {
            Ok(JwkAlgorithm::Signing(algorithm)) => Some(algorithm),
            _ => None,
        })
        .min_by_key(|algorithm| algorithm.recommended_rank()))
}

async fn write_default_signing_algorithm<C: ConnectionTrait>(
    txn: &C,
    algorithm: JwaSigningAlgorithm,
) -> Result<(), KeyRepositoryError> {
    let changes = identity_application::setting::SettingChanges::default()
        .set_section_field(
            &identity_application::openid_connect::settings::OpenIdConnectSettings {
                default_signing_algorithm: Some(algorithm),
                ..Default::default()
            },
            "default_signing_algorithm",
        )
        .map_err(storage)?;
    write_settings(txn, changes).await.map_err(storage)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use identity_domain::key::{KeyOid, KeyRepository, KeyUse};
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, Value};
    use uuid::Uuid;

    use super::PgKeyRepository;
    use crate::database::{
        entity::{key_jwk, setting},
        timestamp::ToDb,
    };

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
                ("updated_at", Value::ChronoDateTimeUtc(None)),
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
                ("updated_at", Value::ChronoDateTimeUtc(None)),
                ("algorithm", Value::String(None)),
                ("has_certificate", Value::from(true)),
            ])]])
            .append_query_results([[BTreeMap::from([
                ("key_oid", Value::from(asym_oid)),
                ("algorithm", Value::from("EdDSA")),
                ("oid", Value::from(jwk_oid)),
            ])]])
            .into_connection();
        let repo = PgKeyRepository::new(db.clone());

        let sym = repo
            .find(KeyOid::from_uuid(sym_oid))
            .await
            .unwrap()
            .unwrap();
        let asym = repo
            .find(KeyOid::from_uuid(asym_oid))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(sym.key_use, KeyUse::DataProtection);
        assert_eq!(sym.algorithms, vec!["AES-256-GCM"]);
        assert!(!sym.has_certificate);

        assert_eq!(asym.key_use, KeyUse::Signing);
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

    #[tokio::test]
    async fn revoking_last_active_signing_key_is_rejected_even_when_active_kem_key_exists() {
        use identity_domain::key::repository::KeyRepositoryError;
        use jiff::SignedDuration;

        use super::{KeyLifecycleRow, ensure_another_active_key_remains};

        let now = Timestamp::now();
        let signing_oid = Uuid::new_v4();
        let kem_oid = Uuid::new_v4();
        let current_signing = KeyLifecycleRow {
            id: 10,
            oid: signing_oid,
            r#type: "asymmetric".to_owned(),
            algorithm: None,
            created_at: now.to_db(),
            expires_at: (now + SignedDuration::from_hours(24)).to_db(),
            rotated_at: None,
            revoked_at: None,
        };
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            // current_jwks for signing_oid
            .append_query_results([[key_jwk::Model {
                id: 1,
                oid: Uuid::new_v4(),
                key_id: 1,
                algorithm: "ML-DSA-65".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            // other active asymmetric key ids -> kem_oid
            .append_query_results([[BTreeMap::from([("id", Value::from(2_i64))])]])
            // jwks for kem_oid -> HPKE-12 (encryption only)
            .append_query_results([[key_jwk::Model {
                id: 2,
                oid: Uuid::new_v4(),
                key_id: 2,
                algorithm: "HPKE-12".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            .into_connection();

        let err = ensure_another_active_key_remains(&db, &current_signing, now)
            .await
            .unwrap_err();
        assert!(matches!(err, KeyRepositoryError::LastActiveKey), "{err:?}");

        // Revoking an active encryption-only KEM key is allowed even if it is the last encryption-only key.
        let current_kem = KeyLifecycleRow {
            id: 11,
            oid: kem_oid,
            r#type: "asymmetric".to_owned(),
            algorithm: None,
            created_at: now.to_db(),
            expires_at: (now + SignedDuration::from_hours(24)).to_db(),
            rotated_at: None,
            revoked_at: None,
        };
        let db_kem = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[key_jwk::Model {
                id: 2,
                oid: Uuid::new_v4(),
                key_id: 2,
                algorithm: "HPKE-12".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            .into_connection();

        ensure_another_active_key_remains(&db_kem, &current_kem, now)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn revoking_last_active_key_for_default_algorithm_is_rejected_even_when_other_signing_keys_exist()
     {
        use identity_domain::key::{JwaSigningAlgorithm, repository::KeyRepositoryError};
        use jiff::SignedDuration;

        use super::{
            DEFAULT_SIGNING_ALGORITHM_KEY, KeyLifecycleRow, ensure_another_active_key_remains,
        };

        let now = Timestamp::now();
        let mldsa_oid = Uuid::new_v4();
        let es256_oid = Uuid::new_v4();
        let current_mldsa = KeyLifecycleRow {
            id: 20,
            oid: mldsa_oid,
            r#type: "asymmetric".to_owned(),
            algorithm: None,
            created_at: now.to_db(),
            expires_at: (now + SignedDuration::from_hours(24)).to_db(),
            rotated_at: None,
            revoked_at: None,
        };
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            // current_jwks for mldsa_oid
            .append_query_results([[key_jwk::Model {
                id: 1,
                oid: Uuid::new_v4(),
                key_id: 1,
                algorithm: "ML-DSA-65".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            // other active asymmetric key ids -> es256_oid
            .append_query_results([[BTreeMap::from([("id", Value::from(2_i64))])]])
            // other_jwks -> ES256
            .append_query_results([[key_jwk::Model {
                id: 2,
                oid: Uuid::new_v4(),
                key_id: 2,
                algorithm: "ES256".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            // SettingEntity default_signing_algorithm -> ML-DSA-65
            .append_query_results([[setting::Model {
                id: 1,
                oid: Uuid::new_v4(),
                key: DEFAULT_SIGNING_ALGORITHM_KEY.to_owned(),
                value: serde_json::json!("ML-DSA-65"),
                created_at: now.into(),
                updated_at: None,
            }]])
            .into_connection();

        let err = ensure_another_active_key_remains(&db, &current_mldsa, now)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                KeyRepositoryError::DefaultSigningAlgorithmLastKey(JwaSigningAlgorithm::MlDsa65)
            ),
            "{err:?}"
        );

        // Revoking ES256 when default is ML-DSA-65 and ML-DSA-65 is active is allowed.
        let current_es256 = KeyLifecycleRow {
            id: 21,
            oid: es256_oid,
            r#type: "asymmetric".to_owned(),
            algorithm: None,
            created_at: now.to_db(),
            expires_at: (now + SignedDuration::from_hours(24)).to_db(),
            rotated_at: None,
            revoked_at: None,
        };
        let db_ok = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[key_jwk::Model {
                id: 2,
                oid: Uuid::new_v4(),
                key_id: 2,
                algorithm: "ES256".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            .append_query_results([[BTreeMap::from([("id", Value::from(2_i64))])]])
            .append_query_results([[key_jwk::Model {
                id: 1,
                oid: Uuid::new_v4(),
                key_id: 1,
                algorithm: "ML-DSA-65".to_owned(),
                jwk: serde_json::json!({}),
                created_at: now.into(),
                updated_at: None,
            }]])
            .append_query_results([[setting::Model {
                id: 1,
                oid: Uuid::new_v4(),
                key: DEFAULT_SIGNING_ALGORITHM_KEY.to_owned(),
                value: serde_json::json!("ML-DSA-65"),
                created_at: now.into(),
                updated_at: None,
            }]])
            .into_connection();

        ensure_another_active_key_remains(&db_ok, &current_es256, now)
            .await
            .unwrap();
    }
}
