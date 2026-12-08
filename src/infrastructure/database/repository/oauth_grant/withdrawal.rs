//! Transaction-scoped SQL primitives for permanently withdrawing
//! `client_authorization` artifacts.

use identity_domain::client::ClientWithdrawal;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, QueryFilter,
    sea_query::{Expr, Func},
};
use serde_json::json;

use crate::database::{entity::client_authorization, query::jsonb_set};

const PENDING_FLOW_TYPES: [&str; 5] = [
    "pushed_authorization_request",
    "authorization_request",
    "authorization_code",
    "device_authorization_request",
    "device_authorization",
];

/// Permanently withdraw the matching authorization artifacts.
pub(in crate::database) async fn withdraw_artifacts<C: ConnectionTrait>(
    db: &C,
    matching: Condition,
) -> Result<(), DbErr> {
    use client_authorization::{Column, Entity};

    Entity::update_many()
        .col_expr(
            Column::RevokedAt,
            Func::coalesce([
                Expr::col((Entity, Column::RevokedAt)),
                Expr::current_timestamp(),
            ])
            .into(),
        )
        .col_expr(Column::UpdatedAt, Expr::current_timestamp())
        .col_expr(Column::Data, authority_withdrawn())
        .filter(matching)
        .exec(db)
        .await?;
    Ok(())
}

/// Artifact data recording that `revoked_at` came from a withdrawal rather than
/// from using up a single-use artifact, whose successors may still be issued.
pub(in crate::database) fn authority_withdrawn() -> Expr {
    jsonb_set(
        (
            client_authorization::Entity,
            client_authorization::Column::Data,
        ),
        "_authority_withdrawn",
        Expr::value(json!(true)),
    )
}

/// Permanently withdraw every authorization artifact owned by one client.
///
/// `revoked_at` is coalesced rather than replaced so consumed/expired artifacts
/// keep their original fact. The `_authority_withdrawn` marker is added even to
/// already-revoked parents and is never removed. Registration access tokens
/// govern the separate client-registration endpoint; their lifecycle belongs to
/// registration rather than resource authorization.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(
        db.system = "postgresql",
        db.operation = "withdraw_client_authorization_artifacts"
    )
)]
pub(in crate::database) async fn withdraw_client_authorizations<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<(), DbErr> {
    withdraw_artifacts(
        db,
        Condition::all()
            .add(client_authorization::Column::ClientId.eq(client_id))
            .add(client_authorization::Column::Type.ne("registration_access_token")),
    )
    .await
}

/// Permanently withdraw only pending authorization-flow artifacts owned by one
/// client, leaving already-issued access and refresh tokens intact.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(
        db.system = "postgresql",
        db.operation = "withdraw_client_pending_authorization_artifacts"
    )
)]
pub(in crate::database) async fn withdraw_client_pending_authorizations<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<(), DbErr> {
    withdraw_artifacts(
        db,
        Condition::all()
            .add(client_authorization::Column::ClientId.eq(client_id))
            .add(client_authorization::Column::Type.is_in(PENDING_FLOW_TYPES)),
    )
    .await
}

/// Apply the computed [`ClientWithdrawal`] tier for `client_id`.
pub(in crate::database) async fn apply_client_withdrawal<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    withdrawal: ClientWithdrawal,
) -> Result<(), DbErr> {
    match withdrawal {
        ClientWithdrawal::None => Ok(()),
        ClientWithdrawal::PendingFlows => {
            withdraw_client_pending_authorizations(db, client_id).await
        }
        ClientWithdrawal::All => withdraw_client_authorizations(db, client_id).await,
    }
}
