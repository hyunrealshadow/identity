use super::openid_connect_row::{openid_connect_row_id, openid_connect_row_of};
use identity_domain::{
    client::{
        ClientCredentialData, ClientCredentialType, ClientOid, ClientRepositoryError,
        IssueClientSecret, LoginRotationPolicy, LoginRuntimeConfig,
    },
    secret::{SecretOwnerKind, SecretPurpose, Stored},
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, FromQueryResult, JoinType,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait, sea_query::Expr,
};

use super::{codec::credential_record_from_model, credential::insert_credential};
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect_credential,
        client_openid_connect_credential::{
            Column as ClientOpenIdConnectCredentialColumn,
            Entity as ClientOpenIdConnectCredentialEntity,
        },
        secret::{self, Entity as SecretEntity},
    },
    query::advisory_transaction_lock,
    repository::secret::rows as secret_rows,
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

/// The newest active secret of a client, read with the secret stored for it
/// in one statement.
async fn latest_active_secret<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    now: Timestamp,
) -> Result<
    Option<(
        client_openid_connect_credential::Model,
        Option<secret::Model>,
    )>,
    ClientRepositoryError,
> {
    ClientOpenIdConnectCredentialEntity::find()
        .filter(
            ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                .in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(
            ClientOpenIdConnectCredentialColumn::Type
                .eq(ClientCredentialType::ClientSecret.to_string()),
        )
        .filter(ClientOpenIdConnectCredentialColumn::RevokedAt.is_null())
        .filter(ClientOpenIdConnectCredentialColumn::ExpiresAt.gt(now.to_db()))
        .join(
            JoinType::LeftJoin,
            secret_rows::held_for::<ClientOpenIdConnectCredentialEntity>(
                ClientOpenIdConnectCredentialColumn::Oid,
                SecretOwnerKind::ClientCredential,
                SecretPurpose::ClientSecret,
            ),
        )
        .select_also(SecretEntity)
        .order_by_desc(ClientOpenIdConnectCredentialColumn::CreatedAt)
        .order_by_desc(ClientOpenIdConnectCredentialColumn::Id)
        .one(db)
        .await
        .map_err(storage)
}

pub(super) async fn login_runtime_config(
    db: &DatabaseConnection,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<Option<Stored<LoginRuntimeConfig>>, ClientRepositoryError> {
    let Some(client) = builtin_login_client(db, client_oid).await? else {
        return Ok(None);
    };
    let Some((credential, secret)) = latest_active_secret(db, client.id, now).await? else {
        return Ok(None);
    };
    let secrets = secret
        .map(secret_rows::decode)
        .transpose()
        .map_err(storage)?
        .into_iter()
        .collect();
    let record =
        credential_record_from_model(ClientOid::from_uuid(client.oid), credential, secrets)?;
    let ClientCredentialData::ClientSecret { secret } = record.data else {
        return Err(ClientRepositoryError::CorruptRecord);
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
        credential_oid: record.summary.oid,
        client_secret: secret,
        generation,
        secret_expires_at: record
            .summary
            .expires_at
            .ok_or(ClientRepositoryError::CorruptRecord)?,
    }))
}

pub(super) async fn rotate_builtin_if_due(
    db: &DatabaseConnection,
    now: Timestamp,
    policy: &LoginRotationPolicy,
    issue: &IssueClientSecret,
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

        let credential = issue()?;
        if !matches!(credential.data, ClientCredentialData::ClientSecret { .. }) {
            return Err(ClientRepositoryError::CredentialNotSecret);
        }
        let openid_connect_id = openid_connect_row_id(&txn, client.id)
            .await
            .map_err(storage)?;
        insert_credential(
            &txn,
            openid_connect_id,
            &credential,
            (now + policy.credential_lifetime).into(),
            now,
        )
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
