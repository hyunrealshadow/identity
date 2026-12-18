use std::collections::HashMap;

use identity_domain::{
    key::{
        CreateKeyJwkInput, JwaSigningAlgorithm, JwkAlgorithm, KeyData, KeyJwk, KeyOid, KeyType,
        KeyUse, KeyWithMaterial, repository::KeyRepositoryError,
    },
    secret::{Sealed, SealedSecret, SecretRef, Stored},
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use super::{
    PgKeyRepository,
    codec::{
        decode_key_data, encode_key_data, encode_public_jwk, normalize_jwk_kid, to_key_jwk,
        to_key_jwk_of, to_stored_key, validate_jwk_algorithm,
    },
};
use crate::database::repository::{
    secret::rows::{self, SecretRowError},
    sql_support::begin_snapshot,
};
use crate::database::{
    entity::{
        key,
        key::{Column as KeyColumn, Entity as KeyEntity},
        key_jwk,
        key_jwk::{Column as KeyJwkColumn, Entity as KeyJwkEntity},
    },
    query::json_text,
    repository::shared::encode_nonnullable_expiry,
    timestamp::ToDb,
};

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> KeyRepositoryError {
    KeyRepositoryError::Storage(Box::new(error))
}

/// The keys `models` store, each with the sealed secret its row references.
/// Read on the caller's connection, so a snapshot sees keys and secrets
/// alike.
pub(super) async fn stored_keys<C: ConnectionTrait>(
    connection: &C,
    models: Vec<key::Model>,
) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
    let references = models
        .iter()
        .map(|model| decode_key_data(&model.data).map(|data| *data.secret()))
        .collect::<Result<Vec<SecretRef>, _>>()?;
    let secrets: HashMap<SecretRef, SealedSecret> =
        rows::load_by_references(connection, &references)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|sealed| (sealed.reference, sealed))
            .collect();
    models
        .into_iter()
        .map(|model| to_stored_key(model, &secrets))
        .collect()
}

pub(super) fn secret_row_error(error: SecretRowError) -> DbErr {
    match error {
        SecretRowError::Storage(error) => error,
        other => DbErr::Custom(other.to_string()),
    }
}

/// Stores a key row and its sealed secret on the caller's transaction, and
/// returns the row's `id`. The secret must have been sealed for this key and
/// the purpose of its type.
pub(crate) async fn insert_sealed_key<C: ConnectionTrait>(
    connection: &C,
    oid: KeyOid,
    data: &Sealed<KeyData>,
    expires_at: Option<Timestamp>,
    rotated_from: Option<Uuid>,
    now: Timestamp,
) -> Result<i64, DbErr> {
    let sealed = data.secret();
    if sealed.owner != data.secret_purpose().owner(oid.as_uuid())
        || sealed.purpose != data.secret_purpose()
    {
        return Err(DbErr::Custom(
            "key secret is sealed for another key or purpose".to_owned(),
        ));
    }
    let encoded = encode_key_data(&data.map_secret_ref(|sealed| sealed.reference))
        .map_err(|error| DbErr::Custom(error.to_string()))?;
    let inserted = key::ActiveModel {
        oid: Set(oid.as_uuid()),
        r#type: Set(data.key_type().to_string()),
        data: Set(encoded),
        expires_at: Set(encode_nonnullable_expiry(expires_at)),
        revoked_at: Set(None),
        rotated_from_oid: Set(rotated_from),
        rotated_at: Set(None),
        created_at: Set(now.into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(connection)
    .await?;
    rows::insert(connection, sealed, now)
        .await
        .map_err(secret_row_error)?;
    Ok(inserted.id)
}

impl PgKeyRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_model_by_oid"))]
    async fn find_model_by_oid(
        &self,
        oid: KeyOid,
    ) -> Result<Option<key::Model>, KeyRepositoryError> {
        KeyEntity::find()
            .filter(KeyColumn::Oid.eq(oid.as_uuid()))
            .one(&self.db)
            .await
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    pub(super) async fn find_by_oid_impl(
        &self,
        oid: KeyOid,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let models = KeyEntity::find()
            .filter(KeyColumn::Oid.eq(oid.as_uuid()))
            .all(&txn)
            .await
            .map_err(storage)?;
        let key = stored_keys(&txn, models).await?.pop();
        txn.commit().await.map_err(storage)?;
        Ok(key)
    }

    /// Sets the use and published algorithms of each key from the bindings it
    /// publishes, which is what tells a signing key from a request encryption
    /// key.
    pub(super) async fn with_published_use(
        &self,
        mut keys: Vec<Stored<KeyWithMaterial>>,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let asymmetric = keys
            .iter()
            .filter(|key| key.descriptor.key_type == KeyType::Asymmetric)
            .map(|key| key.descriptor.oid.as_uuid())
            .collect::<Vec<_>>();
        if asymmetric.is_empty() {
            return Ok(keys);
        }
        let mut published: HashMap<Uuid, Vec<JwkAlgorithm>> = HashMap::new();
        for (algorithm, key_oid) in KeyJwkEntity::find()
            .select_only()
            .column(KeyJwkColumn::Algorithm)
            .column(KeyColumn::Oid)
            .inner_join(key::Entity)
            .filter(KeyColumn::Oid.is_in(asymmetric))
            .into_tuple::<(String, Uuid)>()
            .all(&self.db)
            .await
            .map_err(storage)?
        {
            if let Ok(algorithm) = algorithm.parse() {
                published.entry(key_oid).or_default().push(algorithm);
            }
        }
        for key in &mut keys {
            let algorithms = published
                .remove(&key.descriptor.oid.as_uuid())
                .unwrap_or_default();
            key.descriptor.key_use = KeyUse::of(key.descriptor.key_type, &algorithms);
            if key.descriptor.key_type == KeyType::Asymmetric {
                key.descriptor.algorithms = algorithms
                    .iter()
                    .map(|algorithm| algorithm.as_str().to_owned())
                    .collect();
            }
        }
        Ok(keys)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_active_asymmetric"))]
    pub(super) async fn list_active_asymmetric_impl(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let models = KeyEntity::find()
            .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(Timestamp::now().to_db()))
            .order_by_desc(KeyColumn::CreatedAt)
            .order_by_desc(KeyColumn::Oid)
            .all(&txn)
            .await
            .map_err(storage)?;
        let keys = stored_keys(&txn, models).await?;
        txn.commit().await.map_err(storage)?;
        Ok(keys)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_decryptable_symmetric"))]
    pub(super) async fn list_decryptable_symmetric_impl(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let models = KeyEntity::find()
            .filter(KeyColumn::Type.eq(KeyType::Symmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .all(&txn)
            .await
            .map_err(storage)?;
        let keys = stored_keys(&txn, models).await?;
        txn.commit().await.map_err(storage)?;
        Ok(keys)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create"))]
    pub(super) async fn create_impl(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        expires_at: Option<Timestamp>,
    ) -> Result<Stored<KeyWithMaterial>, KeyRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        insert_sealed_key(&txn, oid, data, expires_at, None, Timestamp::now())
            .await
            .map_err(storage)?;
        txn.commit().await.map_err(storage)?;
        self.find_by_oid_impl(oid)
            .await?
            .ok_or(KeyRepositoryError::NotFound)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_certificate_by_oid"))]
    pub(super) async fn update_certificate_by_oid_impl(
        &self,
        oid: KeyOid,
        certificate_pem: &str,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        let Some(model) = self.find_model_by_oid(oid).await? else {
            return Ok(None);
        };

        let data = match decode_key_data(&model.data)? {
            KeyData::Asymmetric(mut data) => {
                data.certificate = Some(certificate_pem.to_owned());
                KeyData::Asymmetric(data)
            }
            KeyData::Symmetric(_) => {
                return Err(KeyRepositoryError::CertificateRequiresAsymmetricKey);
            }
        };

        // Only the certificate changes; the reference to the sealed private
        // key is written back as it was.
        let now = Timestamp::now();
        KeyEntity::update_many()
            .col_expr(KeyColumn::Data, Expr::value(encode_key_data(&data)?))
            .col_expr(KeyColumn::UpdatedAt, Expr::value(Some(now.to_db())))
            .filter(KeyColumn::Id.eq(model.id))
            .filter(Expr::col(KeyColumn::Data).eq(model.data))
            .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(now.to_db()))
            .exec(&self.db)
            .await
            .map_err(storage)?;
        self.find_by_oid_impl(oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_by_oid"))]
    pub(super) async fn revoke_by_oid_impl(
        &self,
        oid: KeyOid,
        revoked_at: Timestamp,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        KeyEntity::update_many()
            .col_expr(KeyColumn::RevokedAt, Expr::value(Some(revoked_at.to_db())))
            .col_expr(
                KeyColumn::UpdatedAt,
                Expr::value(Some(Timestamp::now().to_db())),
            )
            .filter(KeyColumn::Oid.eq(oid.as_uuid()))
            .filter(KeyColumn::RevokedAt.is_null())
            .exec(&self.db)
            .await
            .map_err(storage)?;
        self.find_by_oid_impl(oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create_jwk_batch"))]
    pub(super) async fn create_jwk_batch_impl(
        &self,
        inputs: Vec<CreateKeyJwkInput>,
    ) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
        if inputs.is_empty() {
            return Ok(vec![]);
        }

        let now = Timestamp::now();
        let key_ids: HashMap<Uuid, i64> = key::Entity::find()
            .select_only()
            .column(KeyColumn::Oid)
            .column(KeyColumn::Id)
            .filter(KeyColumn::Oid.is_in(inputs.iter().map(|input| input.key_oid.as_uuid())))
            .into_tuple::<(Uuid, i64)>()
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .collect();
        let mut key_oids = HashMap::new();
        let models: Vec<key_jwk::ActiveModel> = inputs
            .into_iter()
            .map(|input| {
                let key_oid = input.key_oid.as_uuid();
                let key_id = *key_ids.get(&key_oid).ok_or(KeyRepositoryError::NotFound)?;
                key_oids.insert(key_id, key_oid);
                let oid = Uuid::new_v4();
                validate_jwk_algorithm(&input.jwk, input.algorithm)?;
                let jwk = normalize_jwk_kid(input.jwk, oid);
                let jwk = encode_public_jwk(&jwk)?;

                Ok(key_jwk::ActiveModel {
                    oid: Set(oid),
                    key_id: Set(key_id),
                    algorithm: Set(input.algorithm.to_string()),
                    jwk: Set(jwk),
                    created_at: Set(now.into()),
                    ..Default::default()
                })
            })
            .collect::<Result<_, KeyRepositoryError>>()?;

        let results = KeyJwkEntity::insert_many(models)
            .exec_with_returning(&self.db)
            .await
            .map_err(storage)?;

        results
            .into_iter()
            .map(|model| {
                let key_oid = key_oids[&model.key_id];
                to_key_jwk(model, key_oid)
            })
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_active_jwks"))]
    pub(super) async fn list_active_jwks_impl(&self) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
        list_active_jwks_with_conn(&self.db).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_active_jwk_by_key_oid_and_algorithm"))]
    pub(super) async fn find_active_jwk_by_key_oid_and_algorithm_impl(
        &self,
        key_oid: KeyOid,
        algorithm: JwaSigningAlgorithm,
    ) -> Result<Option<KeyJwk>, KeyRepositoryError> {
        KeyJwkEntity::find()
            .find_also_related(key::Entity)
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(Timestamp::now().to_db()))
            .filter(KeyColumn::Oid.eq(key_oid.as_uuid()))
            .filter(KeyJwkColumn::Algorithm.eq(algorithm.as_str()))
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(to_key_jwk_of)
            .transpose()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "delete_jwks_by_key_oid"))]
    pub(super) async fn delete_jwks_by_key_oid_impl(
        &self,
        key_oid: KeyOid,
    ) -> Result<(), KeyRepositoryError> {
        KeyJwkEntity::delete_many()
            .filter(
                KeyJwkColumn::KeyId.in_subquery(
                    key::Entity::find()
                        .select_only()
                        .column(KeyColumn::Id)
                        .filter(KeyColumn::Oid.eq(key_oid.as_uuid()))
                        .into_query(),
                ),
            )
            .exec(&self.db)
            .await
            .map_err(storage)?;
        Ok(())
    }
}

async fn list_active_jwks_with_conn(
    db: &DatabaseConnection,
) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
    KeyJwkEntity::find()
        .find_also_related(key::Entity)
        .filter(KeyColumn::RevokedAt.is_null())
        .filter(KeyColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .order_by_desc(Expr::col((key::Entity, KeyColumn::CreatedAt)))
        .order_by_desc(Expr::col((key::Entity, KeyColumn::Oid)))
        .order_by_asc(Expr::expr(
            Expr::case(
                json_text((key_jwk::Entity, KeyJwkColumn::Jwk), "use").eq("sig"),
                0,
            )
            .finally(1),
        ))
        .order_by_asc(Expr::col((key_jwk::Entity, KeyJwkColumn::Algorithm)))
        .order_by_asc(Expr::col((key_jwk::Entity, KeyJwkColumn::Oid)))
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(to_key_jwk_of)
        .collect()
}
