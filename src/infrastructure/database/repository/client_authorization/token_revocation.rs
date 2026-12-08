use super::{query_error, query_failed};
use crate::database::timestamp::ToDb;
use crate::database::{
    audit,
    client_authorization_boundary::authority_withdrawn,
    entity::{
        client,
        client::Entity as ClientEntity,
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
    },
    query::{advisory_transaction_lock, json_text},
    repository::client_authorization_query as query,
};
use identity_domain::audit::{AuditAction, AuditActor, AuditFailureReason, AuditRecord};
use identity_domain::{
    client::model::ClientOid,
    client_authorization::{ClientAuthorizationRepositoryError, ClientAuthorizationType},
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, TransactionTrait,
    sea_query::{Expr, ExprTrait, Func, SimpleExpr},
};
use serde_json::Value;
use uuid::Uuid;

/// The user a grant was issued to, from its stored data.
fn grant_user(data: &Value) -> Option<Uuid> {
    data["user_oid"]
        .as_str()
        .and_then(|oid| Uuid::parse_str(oid).ok())
}

/// The user and client of one stored grant, read in a single query.
async fn grant_parties(
    transaction: &DatabaseTransaction,
    oid: Uuid,
) -> Result<(Option<Uuid>, Option<Uuid>), DbErr> {
    let row = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid))
        .find_also_related(ClientEntity)
        .one(transaction)
        .await?;
    Ok(row.map_or((None, None), |(grant, client)| {
        (grant_user(&grant.data), client.map(|client| client.oid))
    }))
}

/// A replayed or revoked token: the client presented it, and it belongs to
/// the user it was issued to.
fn token_record(
    record: AuditRecord,
    user_oid: Option<Uuid>,
    client_oid: Option<Uuid>,
) -> AuditRecord {
    let mut record = AuditRecord {
        target_oid: user_oid,
        ..record
    };
    if let Some(client_oid) = client_oid {
        record = record
            .client(client_oid)
            .default_actor(AuditActor::client(client_oid));
    }
    record
}

async fn lock_family_root(
    transaction: &DatabaseTransaction,
    root_oid: Uuid,
) -> Result<(), ClientAuthorizationRepositoryError> {
    transaction
        .query_one(&advisory_transaction_lock(
            Func::cust("hashtextextended")
                .args([Expr::value(root_oid.to_string()), Expr::value(0_i64)]),
        ))
        .await
        .map_err(query_error("client_authorization.lock_refresh_family"))?;
    Ok(())
}

/// Whether the grant behind a root refresh token was already terminated.
pub(super) fn grant_ended(root: &Value) -> bool {
    root["_authority_withdrawn"] == true
        || root["replay_detected"] == true
        || root["grant_revoked"] == true
}

/// Locks the refresh families issued from a code whose row is locked, so no
/// rotation can store a successor the caller does not see. Returns whether one
/// of those grants was already terminated.
async fn lock_code_families(
    transaction: &DatabaseTransaction,
    authorization_code_oid: Uuid,
) -> Result<bool, ClientAuthorizationRepositoryError> {
    let data = (
        client_authorization::Entity,
        ClientAuthorizationColumn::Data,
    );
    let roots = ClientAuthorizationEntity::find()
        .filter(
            ClientAuthorizationColumn::Type.eq(ClientAuthorizationType::RefreshToken.to_string()),
        )
        .filter(json_text(data, "authorization_code_oid").eq(authorization_code_oid.to_string()))
        .filter(json_text(data, "rotated_from").is_null())
        .order_by_asc(ClientAuthorizationColumn::Oid);
    let error = "client_authorization.lock_code_families";
    for root in roots
        .clone()
        .all(transaction)
        .await
        .map_err(query_error(error))?
    {
        lock_family_root(transaction, root.oid).await?;
    }
    // Read again: a grant may have ended while its lock was awaited.
    Ok(roots
        .all(transaction)
        .await
        .map_err(query_error(error))?
        .iter()
        .any(|root| grant_ended(&root.data)))
}

pub(super) async fn lock_refresh_family(
    transaction: &DatabaseTransaction,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    reject_compromised: bool,
) -> Result<Uuid, ClientAuthorizationRepositoryError> {
    let root = transaction
        .query_one(&query::refresh_root(refresh_oid, client_oid.as_uuid()))
        .await
        .map_err(query_error("client_authorization.lock_refresh_family"))?
        .ok_or_else(|| {
            query_failed(
                "client_authorization.lock_refresh_family",
                DbErr::RecordNotFound("refresh token family not found".into()),
            )
        })?;
    let root_oid: Uuid = root
        .try_get("", "root_oid")
        .map_err(query_error("client_authorization.lock_refresh_family"))?;
    lock_family_root(transaction, root_oid).await?;
    if reject_compromised {
        let row = transaction
            .query_one(&query::refresh_compromised(root_oid))
            .await
            .map_err(query_error("client_authorization.lock_refresh_family"))?
            .ok_or_else(|| {
                query_failed(
                    "client_authorization.lock_refresh_family",
                    DbErr::RecordNotFound("refresh token family root not found".into()),
                )
            })?;
        let compromised: bool = row
            .try_get("", "compromised")
            .map_err(query_error("client_authorization.lock_refresh_family"))?;
        if compromised {
            return Err(query_failed(
                "client_authorization.lock_refresh_family",
                DbErr::RecordNotFound("refresh token family was revoked".into()),
            ));
        }
    }
    Ok(root_oid)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_access_tokens_for_authorization_code"))]
pub(super) async fn revoke_access_tokens_for_authorization_code(
    db: &DatabaseConnection,
    authorization_code_oid: Uuid,
) -> Result<(), ClientAuthorizationRepositoryError> {
    let now = Timestamp::now();
    let transaction = db.begin().await.map_err(query_error(
        "client_authorization.revoke_access_tokens_for_authorization_code",
    ))?;
    // Client, code, then families: registration writers lock the client before
    // its authorizations, and a rotation holding a family waits for the client.
    ClientEntity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(
            client::Column::Id.in_subquery(
                ClientAuthorizationEntity::find()
                    .select_only()
                    .column(ClientAuthorizationColumn::ClientId)
                    .filter(ClientAuthorizationColumn::Oid.eq(authorization_code_oid))
                    .into_query(),
            ),
        )
        .lock_shared()
        .into_tuple::<i64>()
        .one(&transaction)
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_tokens_for_authorization_code",
        ))?;
    let code = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(authorization_code_oid))
        .lock_exclusive()
        .one(&transaction)
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_tokens_for_authorization_code",
        ))?;
    let Some(code) = code else {
        return Ok(());
    };
    let grant_ended = lock_code_families(&transaction, authorization_code_oid).await?;
    // Withdrawing again is harmless; only the first replay of a live grant is
    // audited.
    let audited = !grant_ended && code.data["_authority_withdrawn"] != true;
    let changed = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::RevokedAt,
            Func::coalesce([
                Expr::col((
                    client_authorization::Entity,
                    ClientAuthorizationColumn::RevokedAt,
                )),
                Expr::current_timestamp(),
            ])
            .into(),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(now.to_db().into()),
        )
        // A replay withdraws the code and all descendants, including consumed
        // refresh parents that another exchange may already be processing.
        .col_expr(ClientAuthorizationColumn::Data, authority_withdrawn())
        .filter(
            Condition::all()
                .add(ClientAuthorizationColumn::Type.is_in([
                    ClientAuthorizationType::AuthorizationCode.to_string(),
                    ClientAuthorizationType::AccessToken.to_string(),
                    ClientAuthorizationType::RefreshToken.to_string(),
                ]))
                .add(
                    Condition::any()
                        .add(ClientAuthorizationColumn::Oid.eq(authorization_code_oid))
                        .add(
                            json_text(
                                (
                                    client_authorization::Entity,
                                    ClientAuthorizationColumn::Data,
                                ),
                                "authorization_code_oid",
                            )
                            .eq(authorization_code_oid.to_string()),
                        ),
                ),
        )
        .exec(&transaction)
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_tokens_for_authorization_code",
        ))?;

    if audited && changed.rows_affected > 0 {
        let (user_oid, client_oid) = grant_parties(&transaction, authorization_code_oid)
            .await
            .map_err(query_error(
                "client_authorization.revoke_access_tokens_for_authorization_code",
            ))?;
        audit::record(
            &transaction,
            token_record(
                AuditRecord::failure(
                    AuditAction::TokenReplay,
                    AuditFailureReason::ReplayDetected,
                    None,
                ),
                user_oid,
                client_oid,
            ),
        )
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_tokens_for_authorization_code",
        ))?;
    }
    transaction.commit().await.map_err(query_error(
        "client_authorization.revoke_access_tokens_for_authorization_code",
    ))?;
    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_if_active"))]
pub(super) async fn revoke_if_active(
    db: &DatabaseConnection,
    oid: Uuid,
    type_: ClientAuthorizationType,
    now: Timestamp,
) -> Result<bool, ClientAuthorizationRepositoryError> {
    let transaction = db
        .begin()
        .await
        .map_err(query_error("client_authorization.revoke_if_active"))?;
    let result = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::RevokedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .filter(
            Condition::all()
                .add(ClientAuthorizationColumn::Oid.eq(oid))
                .add(ClientAuthorizationColumn::Type.eq(type_.to_string()))
                .add(ClientAuthorizationColumn::RevokedAt.is_null())
                .add(ClientAuthorizationColumn::ExpiresAt.gt(now.to_db())),
        )
        .exec(&transaction)
        .await
        .map_err(query_error("client_authorization.revoke_if_active"))?;

    let changed = result.rows_affected == 1;
    transaction
        .commit()
        .await
        .map_err(query_error("client_authorization.revoke_if_active"))?;
    Ok(changed)
}

/// Terminates a grant whose rotated refresh token was presented again, with
/// its family lock held, and audits the replay.
pub(super) async fn terminate_replayed_grant(
    transaction: &DatabaseTransaction,
    root_oid: Uuid,
    data: &Value,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<(), ClientAuthorizationRepositoryError> {
    let authorization_code_oid = data["authorization_code_oid"].as_str().unwrap_or("");
    let device_authorization_oid = data["device_authorization_oid"].as_str().unwrap_or("");

    transaction
        .execute(&query::mark_refresh_flag(root_oid, "replay_detected", now))
        .await
        .map_err(query_error("client_authorization.terminate_replayed_grant"))?;
    transaction
        .execute(&query::revoke_refresh_family(
            root_oid,
            client_oid.as_uuid(),
            authorization_code_oid,
            device_authorization_oid,
            now,
        ))
        .await
        .map_err(query_error("client_authorization.terminate_replayed_grant"))?;
    if !device_authorization_oid.is_empty() {
        transaction
            .execute(&query::revoke_token_for_client(
                Expr::col(ClientAuthorizationColumn::Oid)
                    .cast_as("text")
                    .eq(device_authorization_oid),
                client_oid.as_uuid(),
                "device_authorization",
                now,
            ))
            .await
            .map_err(query_error("client_authorization.terminate_replayed_grant"))?;
    }
    audit::record(
        transaction,
        token_record(
            AuditRecord::failure(
                AuditAction::TokenReplay,
                AuditFailureReason::ReplayDetected,
                None,
            ),
            grant_user(data),
            Some(client_oid.as_uuid()),
        ),
    )
    .await
    .map_err(query_error("client_authorization.terminate_replayed_grant"))?;
    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_access_token_for_client"))]
pub(super) async fn revoke_access_token_for_client(
    db: &DatabaseConnection,
    access_oid: Uuid,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<(), ClientAuthorizationRepositoryError> {
    let transaction = db.begin().await.map_err(query_error(
        "client_authorization.revoke_access_token_for_client",
    ))?;
    let result = transaction
        .execute(&query::revoke_token_for_client(
            Expr::col(ClientAuthorizationColumn::Oid).eq(access_oid),
            client_oid.as_uuid(),
            "access_token",
            now,
        ))
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_token_for_client",
        ))?;
    if result.rows_affected() > 0 {
        audit::record(
            &transaction,
            token_record(
                AuditRecord::success(AuditAction::AccessTokenRevoke, None),
                grant_parties(&transaction, access_oid)
                    .await
                    .map_err(query_error(
                        "client_authorization.revoke_access_token_for_client",
                    ))?
                    .0,
                Some(client_oid.as_uuid()),
            ),
        )
        .await
        .map_err(query_error(
            "client_authorization.revoke_access_token_for_client",
        ))?;
    }
    transaction.commit().await.map_err(query_error(
        "client_authorization.revoke_access_token_for_client",
    ))?;
    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_refresh_grant_for_client"))]
pub(super) async fn revoke_refresh_grant_for_client(
    db: &DatabaseConnection,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<(), ClientAuthorizationRepositoryError> {
    let transaction = db.begin().await.map_err(query_error(
        "client_authorization.revoke_refresh_grant_for_client",
    ))?;
    let root_oid = lock_refresh_family(&transaction, refresh_oid, client_oid, false).await?;
    let root = transaction
        .query_one(&query::authorization_data(root_oid))
        .await
        .map_err(query_error(
            "client_authorization.revoke_refresh_grant_for_client",
        ))?
        .ok_or_else(|| {
            query_failed(
                "client_authorization.revoke_refresh_grant_for_client",
                DbErr::RecordNotFound("refresh grant root not found".into()),
            )
        })?;
    let data: Value = root.try_get("", "data").map_err(query_error(
        "client_authorization.revoke_refresh_grant_for_client",
    ))?;
    let authorization_code_oid = data["authorization_code_oid"].as_str().unwrap_or("");
    let device_authorization_oid = data["device_authorization_oid"].as_str().unwrap_or("");

    transaction
        .execute(&query::mark_refresh_flag(root_oid, "grant_revoked", now))
        .await
        .map_err(query_error(
            "client_authorization.revoke_refresh_grant_for_client",
        ))?;
    let mut revoked = transaction
        .execute(&query::revoke_refresh_family(
            root_oid,
            client_oid.as_uuid(),
            authorization_code_oid,
            device_authorization_oid,
            now,
        ))
        .await
        .map_err(query_error(
            "client_authorization.revoke_refresh_grant_for_client",
        ))?
        .rows_affected();
    if !device_authorization_oid.is_empty() {
        revoked += transaction
            .execute(&query::revoke_token_for_client(
                Expr::col(ClientAuthorizationColumn::Oid)
                    .cast_as("text")
                    .eq(device_authorization_oid),
                client_oid.as_uuid(),
                "device_authorization",
                now,
            ))
            .await
            .map_err(query_error(
                "client_authorization.revoke_refresh_grant_for_client",
            ))?
            .rows_affected();
    }
    // Revocation is idempotent; presenting an already revoked refresh token
    // again changes nothing and is not a new event.
    if revoked > 0 {
        audit::record(
            &transaction,
            token_record(
                AuditRecord::success(AuditAction::TokenRevoke, None),
                grant_user(&data),
                Some(client_oid.as_uuid()),
            ),
        )
        .await
        .map_err(query_error(
            "client_authorization.revoke_refresh_grant_for_client",
        ))?;
    }
    transaction.commit().await.map_err(query_error(
        "client_authorization.revoke_refresh_grant_for_client",
    ))?;
    Ok(())
}
