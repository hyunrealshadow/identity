use std::collections::HashMap;

use identity_domain::key::{
    CreateKeyJwkInput, JwaSigningAlgorithm, JwkAlgorithm, KeyData, KeyJwk, KeyOid, KeyType, KeyUse,
    KeyWithMaterial, repository::KeyRepositoryError,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, Set,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use super::{
    PgKeyRepository,
    codec::{
        decode_key_data, encode_key_data, encode_public_jwk, normalize_jwk_kid, to_key_jwk,
        to_key_with_material, validate_jwk_algorithm,
    },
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
    ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
        self.find_model_by_oid(oid)
            .await?
            .map(to_key_with_material)
            .transpose()
    }

    /// Sets the use of each key from the bindings it publishes, which is what
    /// tells a signing key from a request encryption key.
    pub(super) async fn with_published_use(
        &self,
        mut keys: Vec<KeyWithMaterial>,
    ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
        let asymmetric = keys
            .iter()
            .filter(|key| key.descriptor.key_type == KeyType::Asymmetric)
            .map(|key| key.descriptor.oid.as_uuid())
            .collect::<Vec<_>>();
        if asymmetric.is_empty() {
            return Ok(keys);
        }
        let mut published: HashMap<Uuid, Vec<JwkAlgorithm>> = HashMap::new();
        for binding in KeyJwkEntity::find()
            .filter(KeyJwkColumn::KeyOid.is_in(asymmetric))
            .all(&self.db)
            .await
            .map_err(storage)?
        {
            if let Ok(algorithm) = binding.algorithm.parse() {
                published
                    .entry(binding.key_oid)
                    .or_default()
                    .push(algorithm);
            }
        }
        for key in &mut keys {
            let algorithms = published
                .remove(&key.descriptor.oid.as_uuid())
                .unwrap_or_default();
            key.descriptor.key_use = KeyUse::of(key.descriptor.key_type, &algorithms);
        }
        Ok(keys)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_active_asymmetric"))]
    pub(super) async fn list_active_asymmetric_impl(
        &self,
    ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
        KeyEntity::find()
            .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(Timestamp::now().to_db()))
            .order_by_desc(KeyColumn::CreatedAt)
            .order_by_desc(KeyColumn::Oid)
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(to_key_with_material)
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_decryptable_symmetric"))]
    pub(super) async fn list_decryptable_symmetric_impl(
        &self,
    ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
        KeyEntity::find()
            .filter(KeyColumn::Type.eq(KeyType::Symmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(to_key_with_material)
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create"))]
    pub(super) async fn create_impl(
        &self,
        data: &KeyData,
        expires_at: Option<Timestamp>,
    ) -> Result<KeyWithMaterial, KeyRepositoryError> {
        let now = Timestamp::now();
        let active = key::ActiveModel {
            oid: Set(Uuid::new_v4()),
            r#type: Set(data.key_type().to_string()),
            data: Set(encode_key_data(data)?),
            expires_at: Set(encode_nonnullable_expiry(expires_at)),
            revoked_at: Set(None),
            created_at: Set(now.into()),
            updated_at: Set(None),
            ..Default::default()
        };

        to_key_with_material(active.insert(&self.db).await.map_err(storage)?)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_certificate_by_oid"))]
    pub(super) async fn update_certificate_by_oid_impl(
        &self,
        oid: KeyOid,
        certificate_pem: &str,
    ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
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

        let now = Timestamp::now();
        let updated = KeyEntity::update_many()
            .col_expr(KeyColumn::Data, Expr::value(encode_key_data(&data)?))
            .col_expr(KeyColumn::UpdatedAt, Expr::value(Some(now.to_db())))
            .filter(KeyColumn::Id.eq(model.id))
            .filter(KeyColumn::Type.eq(KeyType::Asymmetric.to_string()))
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(now.to_db()))
            .exec_with_returning(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .next();
        match updated {
            Some(model) => to_key_with_material(model).map(Some),
            None => self
                .find_model_by_oid(oid)
                .await?
                .map(to_key_with_material)
                .transpose(),
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_by_oid"))]
    pub(super) async fn revoke_by_oid_impl(
        &self,
        oid: KeyOid,
        revoked_at: Timestamp,
    ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
        let updated = KeyEntity::update_many()
            .col_expr(KeyColumn::RevokedAt, Expr::value(Some(revoked_at.to_db())))
            .col_expr(
                KeyColumn::UpdatedAt,
                Expr::value(Some(Timestamp::now().to_db())),
            )
            .filter(KeyColumn::Oid.eq(oid.as_uuid()))
            .filter(KeyColumn::RevokedAt.is_null())
            .exec_with_returning(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .next();
        match updated {
            Some(model) => to_key_with_material(model).map(Some),
            None => self
                .find_model_by_oid(oid)
                .await?
                .map(to_key_with_material)
                .transpose(),
        }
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
        let models: Vec<key_jwk::ActiveModel> = inputs
            .into_iter()
            .map(|input| {
                let oid = Uuid::new_v4();
                validate_jwk_algorithm(&input.jwk, input.algorithm)?;
                let jwk = normalize_jwk_kid(input.jwk, oid);
                let jwk = encode_public_jwk(&jwk)?;

                Ok(key_jwk::ActiveModel {
                    oid: Set(oid),
                    key_oid: Set(input.key_oid.as_uuid()),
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

        results.into_iter().map(to_key_jwk).collect()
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
            .inner_join(key::Entity)
            .filter(KeyColumn::RevokedAt.is_null())
            .filter(KeyColumn::ExpiresAt.gt(Timestamp::now().to_db()))
            .filter(KeyJwkColumn::KeyOid.eq(key_oid.as_uuid()))
            .filter(KeyJwkColumn::Algorithm.eq(algorithm.as_str()))
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(to_key_jwk)
            .transpose()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "delete_jwks_by_key_oid"))]
    pub(super) async fn delete_jwks_by_key_oid_impl(
        &self,
        key_oid: KeyOid,
    ) -> Result<(), KeyRepositoryError> {
        KeyJwkEntity::delete_many()
            .filter(KeyJwkColumn::KeyOid.eq(key_oid.as_uuid()))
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
        .inner_join(key::Entity)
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
        .map(to_key_jwk)
        .collect()
}
