pub mod reference;
pub mod rows;

use async_trait::async_trait;
use identity_domain::secret::{
    KekId, KekUsage, SealedSecret, SecretPurpose, SecretRef, SecretRepository,
    SecretRepositoryError,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait, IdenStatic, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect,
    sea_query::{Expr, ExprTrait, Query, extension::postgres::PgExpr},
};
use strum::IntoEnumIterator;

use crate::database::{
    entity::{
        client_openid_connect_credential, key,
        secret::{self, Entity as SecretEntity},
        setting, user_credential,
    },
    query::json_field,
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

    async fn list_wrapped_with(
        &self,
        kids: &[KekId],
        after: Option<SecretRef>,
        limit: u64,
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError> {
        if kids.is_empty() {
            return Ok(Vec::new());
        }
        let mut query =
            SecretEntity::find().filter(secret::Column::Kid.is_in(kids.iter().map(KekId::as_str)));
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

    async fn count_unowned(&self) -> Result<u64, SecretRepositoryError> {
        let referenced = SecretPurpose::iter().fold(Condition::any(), |held, purpose| {
            held.add(
                Condition::all()
                    .add(secret::Column::OwnerKind.eq(purpose.owner_kind().as_ref()))
                    .add(secret::Column::Purpose.eq(purpose.as_ref()))
                    .add(referenced_by_owner(purpose)),
            )
        });
        SecretEntity::find()
            .filter(referenced.not())
            .count(&self.db)
            .await
            .map_err(storage)
    }
}

/// Whether the owner row of a secret still references it, in the JSON
/// field it holds a secret of `purpose` in.
fn referenced_by_owner(purpose: SecretPurpose) -> Expr {
    fn held_in<C: ColumnTrait + IdenStatic>(oid: C, json: C, field: &str) -> Expr {
        let table = oid.entity_name();
        Expr::exists(
            Query::select()
                .expr(Expr::val(1))
                .from(table.clone())
                .and_where(
                    Expr::col((table.clone(), oid))
                        .equals((SecretEntity, secret::Column::OwnerOid)),
                )
                .and_where(
                    json_field((table, json), field)
                        .cast_json_field("secret_ref")
                        .eq(Expr::col((SecretEntity, secret::Column::Oid)).cast_as("text")),
                )
                .to_owned(),
        )
    }
    use SecretPurpose::*;
    match purpose {
        KeyPrivate => held_in(key::Column::Oid, key::Column::Data, "private_key"),
        KeySymmetric => held_in(key::Column::Oid, key::Column::Data, "key"),
        OtpSeed => held_in(
            user_credential::Column::Oid,
            user_credential::Column::Data,
            "secret",
        ),
        ClientSecret => held_in(
            client_openid_connect_credential::Column::Oid,
            client_openid_connect_credential::Column::Data,
            "secret",
        ),
        SmtpPassword => held_in(setting::Column::Oid, setting::Column::Value, "password"),
        SmtpOauthClientSecret => held_in(
            setting::Column::Oid,
            setting::Column::Value,
            "client_secret",
        ),
        SmtpOauthRefreshToken => held_in(
            setting::Column::Oid,
            setting::Column::Value,
            "refresh_token",
        ),
    }
}
