use crate::database::timestamp::{DbTimestamp, ToDb};
use std::error::Error;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_domain::openid_connect::{
    LoginRotationPolicy, LoginRuntimeConfig, LoginRuntimeRepository, LoginRuntimeRepositoryError,
    OpenIdConnectCredentialData, OpenIdConnectCredentialType,
};
use jiff::{SignedDuration, Timestamp};
use rand::{RngExt, rng};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, FromQueryResult, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use super::openid_connect_credential::serialize_data;
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect_credential,
        client_openid_connect_credential::{
            Column as ClientOpenIdConnectCredentialColumn,
            Entity as ClientOpenIdConnectCredentialEntity,
        },
    },
    query::advisory_transaction_lock,
};

pub struct LoginRuntimeRepositoryImpl {
    db: DatabaseConnection,
}

impl LoginRuntimeRepositoryImpl {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn query_error(error: impl Error + Send + Sync + 'static) -> LoginRuntimeRepositoryError {
    LoginRuntimeRepositoryError::QueryFailed(Box::new(error))
}

fn retirement_expiry(
    current_expires_at: Timestamp,
    now: Timestamp,
    retire_after: SignedDuration,
) -> Option<Timestamp> {
    (current_expires_at > now).then(|| current_expires_at.min(now + retire_after))
}

fn secret_is_due(
    created_at: Timestamp,
    expires_at: Timestamp,
    now: Timestamp,
    policy: &LoginRotationPolicy,
) -> bool {
    created_at <= now - SignedDuration::from_hours(24 * 60)
        || expires_at <= now + policy.rotate_before_expiry
}

async fn builtin_login_client<C: ConnectionTrait>(
    db: &C,
    client_oid: Uuid,
) -> Result<Option<client::Model>, LoginRuntimeRepositoryError> {
    ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid))
        .filter(ClientColumn::BuiltIn.eq(true))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .one(db)
        .await
        .map_err(query_error)
}

#[derive(FromQueryResult)]
struct SecretLifecycleRow {
    id: i64,
    created_at: DbTimestamp,
    expires_at: DbTimestamp,
}

async fn latest_secret_lifecycle<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    active_only: bool,
    now: Timestamp,
) -> Result<Option<SecretLifecycleRow>, LoginRuntimeRepositoryError> {
    let mut query = ClientOpenIdConnectCredentialEntity::find()
        .select_only()
        .columns([
            ClientOpenIdConnectCredentialColumn::Id,
            ClientOpenIdConnectCredentialColumn::CreatedAt,
            ClientOpenIdConnectCredentialColumn::ExpiresAt,
        ])
        .filter(ClientOpenIdConnectCredentialColumn::ClientId.eq(client_id))
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(OpenIdConnectCredentialType::ClientSecret.to_string()),
        )
        .filter(ClientOpenIdConnectCredentialColumn::RevokedAt.is_null())
        .order_by_desc(ClientOpenIdConnectCredentialColumn::CreatedAt)
        .order_by_desc(ClientOpenIdConnectCredentialColumn::Id);
    if active_only {
        query = query.filter(ClientOpenIdConnectCredentialColumn::ExpiresAt.gt(now.to_db()));
    }
    query
        .into_model::<SecretLifecycleRow>()
        .one(db)
        .await
        .map_err(query_error)
}

async fn latest_secret<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    active_only: bool,
    now: Timestamp,
) -> Result<Option<client_openid_connect_credential::Model>, LoginRuntimeRepositoryError> {
    let mut query = ClientOpenIdConnectCredentialEntity::find()
        .filter(ClientOpenIdConnectCredentialColumn::ClientId.eq(client_id))
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(OpenIdConnectCredentialType::ClientSecret.to_string()),
        )
        .filter(ClientOpenIdConnectCredentialColumn::RevokedAt.is_null())
        .order_by_desc(ClientOpenIdConnectCredentialColumn::CreatedAt)
        .order_by_desc(ClientOpenIdConnectCredentialColumn::Id);
    if active_only {
        query = query.filter(ClientOpenIdConnectCredentialColumn::ExpiresAt.gt(now.to_db()));
    }
    query.one(db).await.map_err(query_error)
}

#[async_trait]
impl LoginRuntimeRepository for LoginRuntimeRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "login_runtime_config"))]
    async fn login_runtime_config(
        &self,
        client_oid: Uuid,
        now: Timestamp,
    ) -> Result<Option<LoginRuntimeConfig>, LoginRuntimeRepositoryError> {
        let Some(client) = builtin_login_client(&self.db, client_oid).await? else {
            return Ok(None);
        };
        let Some(credential) = latest_secret(&self.db, client.id, true, now).await? else {
            return Ok(None);
        };
        let Some(secret) = credential
            .data
            .get("secret")
            .and_then(|value| value.as_str())
        else {
            return Ok(None);
        };
        let generation = ClientOpenIdConnectCredentialEntity::find()
            .select_only()
            .column(ClientOpenIdConnectCredentialColumn::Id)
            .filter(ClientOpenIdConnectCredentialColumn::ClientId.eq(client.id))
            .filter(
                ClientOpenIdConnectCredentialColumn::Type
                    .eq(OpenIdConnectCredentialType::ClientSecret.to_string()),
            )
            .count(&self.db)
            .await
            .map_err(query_error)? as i64;
        Ok(Some(LoginRuntimeConfig {
            client_oid: client.oid,
            client_secret: secret.to_owned(),
            generation,
            secret_expires_at: credential.expires_at.instant(),
        }))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rotate_builtin_if_due"))]
    async fn rotate_builtin_if_due(
        &self,
        now: Timestamp,
        policy: &LoginRotationPolicy,
    ) -> Result<u64, LoginRuntimeRepositoryError> {
        let txn = self.db.begin().await.map_err(query_error)?;
        txn.execute(&advisory_transaction_lock(684395120247316901_i64))
            .await
            .map_err(query_error)?;
        let clients = ClientEntity::find()
            .filter(ClientColumn::BuiltIn.eq(true))
            .all(&txn)
            .await
            .map_err(query_error)?;
        let mut rotated = 0;
        for client in clients {
            let Some(current) = latest_secret_lifecycle(&txn, client.id, false, now).await? else {
                continue;
            };
            if !secret_is_due(
                current.created_at.instant(),
                current.expires_at.instant(),
                now,
                policy,
            ) {
                continue;
            }

            let mut secret_bytes = [0_u8; 32];
            rng().fill(&mut secret_bytes);
            let secret = URL_SAFE_NO_PAD.encode(secret_bytes);
            let serialized = serialize_data(OpenIdConnectCredentialData::ClientSecret { secret });
            client_openid_connect_credential::ActiveModel {
                oid: Set(Uuid::new_v4()),
                client_id: Set(client.id),
                r#type: Set(serialized.type_),
                data: Set(serialized.data),
                hint: Set(serialized.hint),
                expires_at: Set((now + policy.credential_lifetime).into()),
                revoked_at: Set(None),
                created_at: Set(now.into()),
                updated_at: Set(None),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(query_error)?;

            if let Some(retiring) =
                retirement_expiry(current.expires_at.instant(), now, policy.retire_after)
            {
                ClientOpenIdConnectCredentialEntity::update_many()
                    .col_expr(
                        ClientOpenIdConnectCredentialColumn::ExpiresAt,
                        Expr::value(retiring.to_db()),
                    )
                    .col_expr(
                        ClientOpenIdConnectCredentialColumn::UpdatedAt,
                        Expr::value(Some(now.to_db())),
                    )
                    .filter(ClientOpenIdConnectCredentialColumn::Id.eq(current.id))
                    .exec(&txn)
                    .await
                    .map_err(query_error)?;
            }
            rotated += 1;
        }
        txn.commit().await.map_err(query_error)?;
        Ok(rotated)
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::openid_connect::LoginRotationPolicy;
    use jiff::{SignedDuration, Timestamp};

    use super::{retirement_expiry, secret_is_due};

    #[test]
    fn retirement_never_extends_or_resurrects_a_credential() {
        let now = "2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap();

        assert_eq!(
            retirement_expiry(
                now - SignedDuration::from_secs(1),
                now,
                SignedDuration::from_hours(24)
            ),
            None
        );
        assert_eq!(
            retirement_expiry(
                now + SignedDuration::from_hours(1),
                now,
                SignedDuration::from_hours(24)
            ),
            Some(now + SignedDuration::from_hours(1))
        );
        assert_eq!(
            retirement_expiry(
                now + SignedDuration::from_hours(24 * 30),
                now,
                SignedDuration::from_hours(24)
            ),
            Some(now + SignedDuration::from_hours(24))
        );
    }

    #[test]
    fn builtin_secret_rotates_at_day_sixty_even_if_legacy_expiry_is_later() {
        let now = "2026-09-28T00:00:00Z".parse::<Timestamp>().unwrap();
        let policy = LoginRotationPolicy {
            credential_lifetime: SignedDuration::from_hours(24 * 90),
            rotate_before_expiry: SignedDuration::from_hours(24 * 30),
            retire_after: SignedDuration::from_hours(24),
        };
        let far_expiry = now + SignedDuration::from_hours(24 * 120);
        assert!(!secret_is_due(
            now - SignedDuration::from_hours(24 * 59),
            far_expiry,
            now,
            &policy
        ));
        assert!(secret_is_due(
            now - SignedDuration::from_hours(24 * 60),
            far_expiry,
            now,
            &policy
        ));
    }

    #[tokio::test]
    async fn rotate_builtin_if_due_checks_lifecycle_without_fetching_secret_data() {
        use std::collections::BTreeMap;

        use identity_domain::openid_connect::LoginRuntimeRepository;
        use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
        use uuid::Uuid;

        use super::LoginRuntimeRepositoryImpl;
        use crate::database::{entity::client, timestamp::ToDb};

        let now = Timestamp::now();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_exec_results([MockExecResult {
                last_insert_id: 0,
                rows_affected: 0,
            }])
            .append_query_results([[client::Model {
                id: 7,
                oid: Uuid::new_v4(),
                protocol: "openid_connect".to_owned(),
                name: "Login".to_owned(),
                names: None,
                description: None,
                descriptions: None,
                built_in: true,
                enabled: true,
                version: Uuid::new_v4(),
                created_at: now.into(),
                updated_at: None,
            }]])
            .append_query_results([[BTreeMap::from([
                ("id", Value::from(11_i64)),
                ("created_at", Value::from(now.to_db())),
                (
                    "expires_at",
                    Value::from((now + SignedDuration::from_hours(24 * 90)).to_db()),
                ),
            ])]])
            .into_connection();
        let repo = LoginRuntimeRepositoryImpl::new(db.clone());
        let policy = LoginRotationPolicy {
            credential_lifetime: SignedDuration::from_hours(24 * 90),
            rotate_before_expiry: SignedDuration::from_hours(24 * 30),
            retire_after: SignedDuration::from_hours(24),
        };

        let rotated = repo.rotate_builtin_if_due(now, &policy).await.unwrap();
        assert_eq!(rotated, 0);

        let log = db.into_transaction_log();
        let lifecycle_sql = format!("{:?}", log[0]);
        assert!(
            lifecycle_sql.contains(r#"\"created_at\""#),
            "{lifecycle_sql}"
        );
        assert!(!lifecycle_sql.contains(r#"\"data\""#), "{lifecycle_sql}");
    }

    #[tokio::test]
    async fn login_runtime_config_counts_generation_via_count_without_loading_history() {
        use std::collections::BTreeMap;

        use identity_domain::openid_connect::LoginRuntimeRepository;
        use sea_orm::{DatabaseBackend, MockDatabase, Value};
        use uuid::Uuid;

        use super::LoginRuntimeRepositoryImpl;
        use crate::database::entity::{client, client_openid_connect_credential};

        let now = Timestamp::now();
        let client_oid = Uuid::new_v4();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[client::Model {
                id: 7,
                oid: client_oid,
                protocol: "openid_connect".to_owned(),
                name: "Login".to_owned(),
                names: None,
                description: None,
                descriptions: None,
                built_in: true,
                enabled: true,
                version: Uuid::new_v4(),
                created_at: now.into(),
                updated_at: None,
            }]])
            .append_query_results([[client_openid_connect_credential::Model {
                id: 11,
                oid: Uuid::new_v4(),
                client_id: 7,
                r#type: "client_secret".to_owned(),
                data: serde_json::json!({ "secret": "active-secret" }),
                hint: "cret".to_owned(),
                expires_at: (now + SignedDuration::from_hours(24 * 90)).into(),
                revoked_at: None,
                created_at: now.into(),
                updated_at: None,
            }]])
            .append_query_results([[BTreeMap::from([("num_items", Value::from(4_i64))])]])
            .into_connection();
        let repo = LoginRuntimeRepositoryImpl::new(db.clone());

        let config = repo
            .login_runtime_config(client_oid, now)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(config.client_secret, "active-secret");
        assert_eq!(config.generation, 4);

        let log = db.into_transaction_log();
        let count_sql = format!("{:?}", log[2]);
        assert!(count_sql.contains("COUNT"), "{count_sql}");
        assert!(!count_sql.contains(r#"\"data\""#), "{count_sql}");
    }
}
