//! Single-use rotation of refresh tokens and detection of their replay.
use super::{
    issuance, query_error, query_failed, target_resource_uris,
    token_revocation::{grant_ended, lock_refresh_family, terminate_replayed_grant},
};
use crate::database::timestamp::ToDb;
use crate::database::{
    entity::{
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
    },
    query::json_text,
};
use identity_domain::{
    client::model::ClientOid,
    client_authorization::{
        ClientAuthorizationRepositoryError, ClientAuthorizationType, PreparedAuthorizationRecord,
        RefreshRotation, SpentRefreshToken,
    },
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait, PaginatorTrait,
    QueryFilter, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use serde_json::Value;
use uuid::Uuid;

const ROTATE: &str = "client_authorization.rotate_refresh_token";
const REJECT: &str = "client_authorization.reject_spent_refresh_token";

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rotate_refresh_token"))]
pub(super) async fn rotate_refresh_token(
    db: &DatabaseConnection,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    issued: Vec<PreparedAuthorizationRecord>,
    now: Timestamp,
) -> Result<RefreshRotation, ClientAuthorizationRepositoryError> {
    let transaction = db.begin().await.map_err(query_error(ROTATE))?;
    // The issued tokens share one subject; their targets are locked together
    // to keep the global lock order.
    let mut live = true;
    if let Some(first) = issued.first() {
        let mut targets: Vec<String> = issued
            .iter()
            .flat_map(|record| target_resource_uris(&record.data))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        live = issuance::lock_subject(&transaction, &first.data, &targets)
            .await?
            .is_ok();
    }
    let root_oid = lock_refresh_family(&transaction, refresh_oid, client_oid, false).await?;
    live = live
        && issuance::lock_client(&transaction, client_oid)
            .await?
            .is_ok();
    if !live {
        // Nothing may be issued, but presenting a rotated token is still a replay.
        let rejected = reject_spent(&transaction, root_oid, refresh_oid, client_oid, now).await?;
        transaction.commit().await.map_err(query_error(ROTATE))?;
        return Ok(RefreshRotation::Rejected(rejected));
    }

    let spent = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::RevokedAt,
            Expr::value(Some(now.to_db())),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            Expr::value(Some(now.to_db())),
        )
        .filter(ClientAuthorizationColumn::Oid.eq(refresh_oid))
        .filter(
            ClientAuthorizationColumn::Type.eq(ClientAuthorizationType::RefreshToken.to_string()),
        )
        .filter(ClientAuthorizationColumn::RevokedAt.is_null())
        .filter(ClientAuthorizationColumn::ExpiresAt.gt(now.to_db()))
        .exec(&transaction)
        .await
        .map_err(query_error(ROTATE))?;
    let outcome = if spent.rows_affected == 1 {
        for record in issued {
            issuance::insert(&transaction, client_oid, record).await?;
        }
        RefreshRotation::Rotated
    } else {
        RefreshRotation::Rejected(
            reject_spent(&transaction, root_oid, refresh_oid, client_oid, now).await?,
        )
    };
    transaction.commit().await.map_err(query_error(ROTATE))?;
    Ok(outcome)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "reject_spent_refresh_token"))]
pub(super) async fn reject_spent_refresh_token(
    db: &DatabaseConnection,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<SpentRefreshToken, ClientAuthorizationRepositoryError> {
    let transaction = db.begin().await.map_err(query_error(REJECT))?;
    let root_oid = lock_refresh_family(&transaction, refresh_oid, client_oid, false).await?;
    let outcome = reject_spent(&transaction, root_oid, refresh_oid, client_oid, now).await?;
    transaction.commit().await.map_err(query_error(REJECT))?;
    Ok(outcome)
}

/// Rotation stores a successor in the transaction that spends the token, so a
/// successor is what tells a rotated token from a revoked one. The family lock
/// makes the grant's ended state authoritative here, on every node.
async fn reject_spent(
    transaction: &DatabaseTransaction,
    root_oid: Uuid,
    refresh_oid: Uuid,
    client_oid: ClientOid,
    now: Timestamp,
) -> Result<SpentRefreshToken, ClientAuthorizationRepositoryError> {
    let presented = stored_data(transaction, refresh_oid).await?;
    let root = stored_data(transaction, root_oid).await?;
    let ended = presented["_authority_withdrawn"] == true || grant_ended(&root);
    if ended || !has_successor(transaction, refresh_oid).await? {
        return Ok(SpentRefreshToken::Ended);
    }
    terminate_replayed_grant(transaction, root_oid, &root, client_oid, now).await?;
    Ok(SpentRefreshToken::Replayed)
}

async fn stored_data(
    transaction: &DatabaseTransaction,
    oid: Uuid,
) -> Result<Value, ClientAuthorizationRepositoryError> {
    ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid))
        .one(transaction)
        .await
        .map_err(query_error(REJECT))?
        .map(|model| model.data)
        .ok_or_else(|| {
            query_failed(
                REJECT,
                DbErr::RecordNotFound("refresh token not found".into()),
            )
        })
}

async fn has_successor(
    transaction: &DatabaseTransaction,
    refresh_oid: Uuid,
) -> Result<bool, ClientAuthorizationRepositoryError> {
    let successors = ClientAuthorizationEntity::find()
        .filter(
            ClientAuthorizationColumn::Type.eq(ClientAuthorizationType::RefreshToken.to_string()),
        )
        .filter(
            json_text(
                (
                    client_authorization::Entity,
                    ClientAuthorizationColumn::Data,
                ),
                "rotated_from",
            )
            .eq(refresh_oid.to_string()),
        )
        .count(transaction)
        .await
        .map_err(query_error(REJECT))?;
    Ok(successors > 0)
}
