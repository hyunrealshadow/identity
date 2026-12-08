//! Liveness checks and persistence shared by every authorization issuance.
use super::{
    LiveAuthorizationState, codec::serialize_data, query_error, query_failed, subject_user_oid,
    token_revocation::lock_refresh_family,
};
use crate::database::{
    entity::{
        client,
        client::Entity as ClientEntity,
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
            Model as ClientAuthorizationModel,
        },
        session, user,
    },
    query::json_text,
    repository::{
        authorization::lifecycle as authorization_lifecycle,
        client as client_authority,
        shared::{lock_available_user, lock_resource_rows, lock_session, lock_user_credentials},
    },
};
use identity_domain::{
    client::ClientOid,
    oauth_grant::{
        ClientAuthorizationData, GrantArtifactRepositoryError, PreparedAuthorizationRecord,
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseTransaction, DbErr, EntityTrait, QueryFilter,
    QuerySelect, QueryTrait, Set,
    sea_query::{Expr, ExprTrait, Func},
};
use uuid::Uuid;

/// Locks and verifies the resources, user, and session an artifact is issued
/// for, ahead of any token family or client lock. The inner error is live state
/// that refuses issuance; the transaction stays usable.
pub(super) async fn lock_subject(
    transaction: &DatabaseTransaction,
    data: &ClientAuthorizationData,
    target_resources: &[String],
) -> Result<Result<(), LiveAuthorizationState>, GrantArtifactRepositoryError> {
    let user_oid = subject_user_oid(data);
    let session_oid = match data {
        ClientAuthorizationData::AuthorizationCode(data) => Some(data.session_oid),
        ClientAuthorizationData::AccessToken(data) => data.session_oid,
        ClientAuthorizationData::RefreshToken(data) => data.session_oid,
        _ => None,
    };
    authorization_lifecycle::lock_authorization_issuance(transaction)
        .await
        .map_err(query_error("oauth_grant.create"))?;
    match lock_resource_rows(transaction, target_resources).await {
        Ok(()) => {}
        Err(DbErr::RecordNotFound(_)) => return Ok(Err(LiveAuthorizationState::ResourceInactive)),
        Err(error) => return Err(query_failed("oauth_grant.create", error)),
    }
    if let Some(user_oid) = user_oid {
        lock_user_credentials(transaction, user_oid)
            .await
            .map_err(query_error("oauth_grant.create"))?;
        if !lock_available_user(transaction, user_oid)
            .await
            .map_err(query_error("oauth_grant.create"))?
        {
            return Ok(Err(LiveAuthorizationState::UserInactive));
        }
    }
    if let Some(session_oid) = session_oid {
        lock_session(transaction, session_oid)
            .await
            .map_err(query_error("oauth_grant.create"))?;
        let mut session_row = session::Entity::find()
            .select_only()
            .column(session::Column::Id)
            .filter(session::Column::Oid.eq(Uuid::from(session_oid)))
            .filter(session::Column::Status.eq("active"))
            .filter(session::Column::RevokedAt.is_null())
            .filter(
                Expr::col((session::Entity, session::Column::ExpiresAt))
                    .gt(Expr::current_timestamp()),
            );
        if let Some(user_oid) = user_oid {
            session_row = session_row.filter(
                session::Column::UserId.in_subquery(
                    user::Entity::find()
                        .select_only()
                        .column(user::Column::Id)
                        .filter(user::Column::Oid.eq(user_oid.as_uuid()))
                        .into_query(),
                ),
            );
        }
        let active = session_row
            .lock_shared()
            .into_tuple::<i64>()
            .one(transaction)
            .await
            .map_err(query_error("oauth_grant.create"))?
            .is_some();
        if !active {
            return Ok(Err(LiveAuthorizationState::SessionInactive));
        }
    }
    Ok(Ok(()))
}

/// Share-locks the client and its protocol registration, and returns its
/// internal id.
pub(super) async fn lock_client(
    transaction: &DatabaseTransaction,
    client_oid: ClientOid,
) -> Result<Result<i64, LiveAuthorizationState>, GrantArtifactRepositoryError> {
    let Some(client_id) = ClientEntity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(client_oid.as_uuid()))
        .filter(client::Column::Enabled.eq(true))
        .lock_shared()
        .into_tuple::<i64>()
        .one(transaction)
        .await
        .map_err(query_error("oauth_grant.create"))?
    else {
        return Ok(Err(LiveAuthorizationState::ClientInactive));
    };
    let configured = client_authority::lock_live_client(transaction, client_id)
        .await
        .map_err(query_error("oauth_grant.create"))?;
    Ok(configured
        .then_some(client_id)
        .ok_or(LiveAuthorizationState::ClientInactive))
}

/// Stores an artifact whose subject is locked, while its client and parent
/// authorization are live.
pub(super) async fn insert(
    transaction: &DatabaseTransaction,
    client_oid: ClientOid,
    record: PreparedAuthorizationRecord,
) -> Result<ClientAuthorizationModel, GrantArtifactRepositoryError> {
    let family_refresh_oid = match &record.data {
        ClientAuthorizationData::RefreshToken(refresh) => refresh.rotated_from,
        ClientAuthorizationData::AccessToken(access) => access.refresh_token_oid,
        _ => None,
    };
    if let Some(parent_oid) = family_refresh_oid {
        lock_refresh_family(transaction, parent_oid.as_uuid(), client_oid, true).await?;
    }
    let client_id = lock_client(transaction, client_oid)
        .await?
        .map_err(query_error("oauth_grant.create"))?;

    let parent = match &record.data {
        ClientAuthorizationData::AccessToken(value) => value
            .refresh_token_oid
            .map(|id| (id, "refresh_token"))
            .or_else(|| {
                value
                    .authorization_code_oid
                    .map(|id| (id, "authorization_code"))
            })
            .or_else(|| {
                value
                    .device_authorization_oid
                    .map(|id| (id, "device_authorization"))
            }),
        ClientAuthorizationData::RefreshToken(value) => value
            .rotated_from
            .map(|id| (id, "refresh_token"))
            .or_else(|| {
                value
                    .authorization_code_oid
                    .map(|id| (id, "authorization_code"))
            })
            .or_else(|| {
                value
                    .device_authorization_oid
                    .map(|id| (id, "device_authorization"))
            }),
        _ => None,
    };
    if let Some((parent, parent_type)) = parent {
        let data_column = (
            client_authorization::Entity,
            ClientAuthorizationColumn::Data,
        );
        let live = ClientAuthorizationEntity::find()
            .select_only()
            .column(ClientAuthorizationColumn::Id)
            .filter(ClientAuthorizationColumn::Oid.eq(parent.as_uuid()))
            .filter(ClientAuthorizationColumn::ClientId.eq(client_id))
            .filter(ClientAuthorizationColumn::Type.eq(parent_type))
            .filter(
                Condition::any()
                    .add(
                        ClientAuthorizationColumn::Type
                            .is_in(["authorization_code", "refresh_token"]),
                    )
                    .add(ClientAuthorizationColumn::RevokedAt.is_null()),
            )
            .filter(
                Expr::expr(Func::coalesce([
                    json_text(data_column, "_authority_withdrawn"),
                    Expr::value("false"),
                ]))
                .ne("true"),
            )
            .filter(ClientAuthorizationColumn::Expired.eq(false))
            .filter(
                Expr::col((
                    client_authorization::Entity,
                    ClientAuthorizationColumn::ExpiresAt,
                ))
                .gt(Expr::current_timestamp()),
            )
            .lock_shared()
            .into_tuple::<i64>()
            .one(transaction)
            .await
            .map_err(query_error("oauth_grant.create"))?;
        if live.is_none() {
            return Err(query_failed(
                "oauth_grant.create",
                LiveAuthorizationState::ParentInactive,
            ));
        }
    }

    let now = Timestamp::now();
    client_authorization::ActiveModel {
        id: Default::default(),
        oid: Set(record.oid.as_uuid()),
        client_id: Set(client_id),
        r#type: Set(record.data.authorization_type().to_string()),
        data: Set(serialize_data(&record.data)?),
        expires_at: Set(record.expires_at.into()),
        completed_at: Set(None),
        revoked_at: Set(None),
        expired: Set(record.expires_at <= now),
        created_at: Set(now.into()),
        updated_at: Set(None),
    }
    .insert(transaction)
    .await
    .map_err(query_error("oauth_grant.create"))
}
