use super::openid_connect_row::{openid_connect_row_id, openid_connect_row_of};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_domain::client::{
    ClientCredentialData, ClientCredentialType, ClientOid, ClientRepositoryError,
    LoginRotationPolicy, LoginRuntimeConfig,
};
use jiff::{SignedDuration, Timestamp};
use rand::{RngExt, rng};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, FromQueryResult, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use super::codec::serialize_credential_data;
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
    timestamp::{DbTimestamp, ToDb},
};

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> ClientRepositoryError {
    ClientRepositoryError::Storage(Box::new(error))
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
    client_oid: ClientOid,
) -> Result<Option<client::Model>, ClientRepositoryError> {
    ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ClientColumn::BuiltIn.eq(true))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .one(db)
        .await
        .map_err(storage)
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
) -> Result<Option<SecretLifecycleRow>, ClientRepositoryError> {
    let mut query = ClientOpenIdConnectCredentialEntity::find()
        .select_only()
        .columns([
            ClientOpenIdConnectCredentialColumn::Id,
            ClientOpenIdConnectCredentialColumn::CreatedAt,
            ClientOpenIdConnectCredentialColumn::ExpiresAt,
        ])
        .filter(
            ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                .in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(ClientCredentialType::ClientSecret.to_string()),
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
        .map_err(storage)
}

async fn latest_secret<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    active_only: bool,
    now: Timestamp,
) -> Result<Option<client_openid_connect_credential::Model>, ClientRepositoryError> {
    let mut query = ClientOpenIdConnectCredentialEntity::find()
        .filter(
            ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                .in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(ClientCredentialType::ClientSecret.to_string()),
        )
        .filter(ClientOpenIdConnectCredentialColumn::RevokedAt.is_null())
        .order_by_desc(ClientOpenIdConnectCredentialColumn::CreatedAt)
        .order_by_desc(ClientOpenIdConnectCredentialColumn::Id);
    if active_only {
        query = query.filter(ClientOpenIdConnectCredentialColumn::ExpiresAt.gt(now.to_db()));
    }
    query.one(db).await.map_err(storage)
}

pub(super) async fn login_runtime_config(
    db: &DatabaseConnection,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<Option<LoginRuntimeConfig>, ClientRepositoryError> {
    let Some(client) = builtin_login_client(db, client_oid).await? else {
        return Ok(None);
    };
    let Some(credential) = latest_secret(db, client.id, true, now).await? else {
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
        .filter(
            ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                .in_subquery(openid_connect_row_of(client.id)),
        )
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(ClientCredentialType::ClientSecret.to_string()),
        )
        .count(db)
        .await
        .map_err(storage)? as i64;
    Ok(Some(LoginRuntimeConfig {
        client_oid: ClientOid::from_uuid(client.oid),
        client_secret: secret.to_owned(),
        generation,
        secret_expires_at: credential.expires_at.instant(),
    }))
}

pub(super) async fn rotate_builtin_if_due(
    db: &DatabaseConnection,
    now: Timestamp,
    policy: &LoginRotationPolicy,
) -> Result<u64, ClientRepositoryError> {
    let txn = db.begin().await.map_err(storage)?;
    txn.execute(&advisory_transaction_lock(684395120247316901_i64))
        .await
        .map_err(storage)?;
    let clients = ClientEntity::find()
        .filter(ClientColumn::BuiltIn.eq(true))
        .all(&txn)
        .await
        .map_err(storage)?;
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
        let serialized = serialize_credential_data(ClientCredentialData::ClientSecret { secret });
        let openid_connect_id = openid_connect_row_id(&txn, client.id)
            .await
            .map_err(storage)?;
        client_openid_connect_credential::ActiveModel {
            oid: Set(Uuid::new_v4()),
            client_openid_connect_id: Set(openid_connect_id),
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
        .map_err(storage)?;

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
                .map_err(storage)?;
        }
        rotated += 1;
    }
    txn.commit().await.map_err(storage)?;
    Ok(rotated)
}

#[cfg(test)]
mod tests {
    use identity_domain::client::LoginRotationPolicy;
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
}
