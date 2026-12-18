pub mod reference;
pub mod rows;

use async_trait::async_trait;
use identity_domain::secret::{
    KekId, KekUsage, SealedSecret, SecretRef, SecretRepository, SecretRepositoryError,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    sea_query::{Expr, ExprTrait},
};

use crate::database::{
    entity::secret::{self, Entity as SecretEntity},
    timestamp::DbTimestamp,
};
use rows::{SecretRowError, decode};

pub struct PgSecretRepository {
    db: DatabaseConnection,
}

impl PgSecretRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

impl From<SecretRowError> for SecretRepositoryError {
    fn from(error: SecretRowError) -> Self {
        match error {
            SecretRowError::Malformed(reference) => Self::Malformed(reference),
            other => Self::Storage(Box::new(other)),
        }
    }
}

fn storage(error: DbErr) -> SecretRepositoryError {
    SecretRepositoryError::Storage(Box::new(error))
}

#[async_trait]
impl SecretRepository for PgSecretRepository {
    async fn find_many(
        &self,
        references: &[SecretRef],
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError> {
        Ok(rows::load_by_references(&self.db, references).await?)
    }

    async fn list_not_wrapped_with(
        &self,
        kid: &KekId,
        after: Option<SecretRef>,
        limit: u64,
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError> {
        let mut query = SecretEntity::find().filter(secret::Column::Kid.ne(kid.as_str()));
        if let Some(after) = after {
            query = query.filter(secret::Column::Oid.gt(after.as_uuid()));
        }
        query
            .order_by_asc(secret::Column::Oid)
            .limit(limit)
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|row| decode(row).map_err(SecretRepositoryError::from))
            .collect()
    }

    async fn replace_wrapping(
        &self,
        previous: &SealedSecret,
        rewrapped: &SealedSecret,
    ) -> Result<bool, SecretRepositoryError> {
        let same_content = previous.reference == rewrapped.reference
            && previous.owner == rewrapped.owner
            && previous.purpose == rewrapped.purpose
            && previous.scheme == rewrapped.scheme
            && previous.nonce == rewrapped.nonce
            && previous.ciphertext == rewrapped.ciphertext;
        if !same_content {
            return Err(SecretRepositoryError::Storage(
                "a rewrap must keep the content of the secret".into(),
            ));
        }
        let updated = SecretEntity::update_many()
            .col_expr(secret::Column::Kid, Expr::value(rewrapped.kid.as_str()))
            .col_expr(
                secret::Column::WrappedDek,
                Expr::value(rewrapped.wrapped_dek.clone()),
            )
            .col_expr(
                secret::Column::DekNonce,
                Expr::value(rewrapped.dek_nonce.to_vec()),
            )
            .col_expr(
                secret::Column::UpdatedAt,
                Expr::value(DbTimestamp::from(Timestamp::now())),
            )
            .filter(secret::Column::Oid.eq(previous.reference.as_uuid()))
            .filter(secret::Column::Kid.eq(previous.kid.as_str()))
            .filter(Expr::col(secret::Column::WrappedDek).eq(previous.wrapped_dek.clone()))
            .filter(Expr::col(secret::Column::DekNonce).eq(previous.dek_nonce.to_vec()))
            .exec(&self.db)
            .await
            .map_err(storage)?;
        Ok(updated.rows_affected == 1)
    }

    async fn kek_usage(&self) -> Result<Vec<KekUsage>, SecretRepositoryError> {
        let rows: Vec<(String, i64)> = SecretEntity::find()
            .select_only()
            .column(secret::Column::Kid)
            .column_as(Expr::col(secret::Column::Id).count(), "secrets")
            .group_by(secret::Column::Kid)
            .order_by_asc(secret::Column::Kid)
            .into_tuple()
            .all(&self.db)
            .await
            .map_err(storage)?;
        rows.into_iter()
            .map(|(kid, secrets)| {
                Ok(KekUsage {
                    kid: KekId::new(kid).map_err(|_| {
                        SecretRepositoryError::Storage("a stored key id is invalid".into())
                    })?,
                    secrets: u64::try_from(secrets).unwrap_or_default(),
                })
            })
            .collect()
    }
}
