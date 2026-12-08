//! Liveness checks and persistence shared by every authorization issuance.
use super::{
    LiveAuthorizationState, query_error, query_failed, serialize_data, subject_user_oid,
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
        authorization_lifecycle, client as client_authority,
        shared::{lock_available_user, lock_resource_rows, lock_session, lock_user_credentials},
    },
};
use identity_domain::{
    client::model::ClientOid,
    client_authorization::{
        ClientAuthorizationData, ClientAuthorizationRepositoryError, PreparedAuthorizationRecord,
    },
    user::UserOid,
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
) -> Result<Result<(), LiveAuthorizationState>, ClientAuthorizationRepositoryError> {
    let user_oid = subject_user_oid(data)?;
    let session_oid = match data {
        ClientAuthorizationData::AuthorizationCode(data) => Some(data.session_oid),
        ClientAuthorizationData::AccessToken(data) => data.session_oid,
        ClientAuthorizationData::RefreshToken(data) => data.session_oid,
        _ => None,
    };
    authorization_lifecycle::lock_authorization_issuance(transaction)
        .await
        .map_err(query_error("client_authorization.create"))?;
    // Resource target rows follow the shared lifecycle lock, in URI order and
    // before the credential/user/session/client/parent sequence below.
    match lock_resource_rows(transaction, target_resources).await {
        Ok(()) => {}
        Err(DbErr::RecordNotFound(_)) => return Ok(Err(LiveAuthorizationState::ResourceInactive)),
        Err(error) => return Err(query_failed("client_authorization.create", error)),
    }
    // Lock order matches password/session transitions: the account
    // credential lock first, then session locks, then the client row and
    // its protocol registration before persistence. Machine tokens carry no user
    // subject and are never mapped to a fake user.
    if let Some(user_oid) = user_oid {
        lock_user_credentials(transaction, UserOid::from_uuid(user_oid))
            .await
            .map_err(query_error("client_authorization.create"))?;
        if !lock_available_user(transaction, UserOid::from_uuid(user_oid))
            .await
            .map_err(query_error("client_authorization.create"))?
        {
            return Ok(Err(LiveAuthorizationState::UserInactive));
        }
    }
    if let Some(session_oid) = session_oid {
        lock_session(transaction, session_oid)
            .await
            .map_err(query_error("client_authorization.create"))?;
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
                        .filter(user::Column::Oid.eq(user_oid))
                        .into_query(),
                ),
            );
        }
        let active = session_row
            .lock_shared()
            .into_tuple::<i64>()
            .one(transaction)
            .await
            .map_err(query_error("client_authorization.create"))?
            .is_some();
        if !active {
            return Ok(Err(LiveAuthorizationState::SessionInactive));
        }
    }
    Ok(Ok(()))
}

/// Share-locks the client and its protocol registration, and returns its
/// internal id. Held through INSERT so disablement, registration changes, or
/// deletion cannot interleave between validation and persistence. Writers lock
/// the client before its authorizations, so this precedes any lock on those.
pub(super) async fn lock_client(
    transaction: &DatabaseTransaction,
    client_oid: ClientOid,
) -> Result<Result<i64, LiveAuthorizationState>, ClientAuthorizationRepositoryError> {
    let Some(client_id) = ClientEntity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(client_oid.as_uuid()))
        .filter(client::Column::Enabled.eq(true))
        .lock_shared()
        .into_tuple::<i64>()
        .one(transaction)
        .await
        .map_err(query_error("client_authorization.create"))?
    else {
        return Ok(Err(LiveAuthorizationState::ClientInactive));
    };
    // Both the client and its protocol registration must still exist.
    let configured = client_authority::lock_live_client(transaction, client_id)
        .await
        .map_err(query_error("client_authorization.create"))?;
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
) -> Result<ClientAuthorizationModel, ClientAuthorizationRepositoryError> {
    let family_refresh_oid = match &record.data {
        ClientAuthorizationData::RefreshToken(refresh) => refresh.rotated_from.as_deref(),
        ClientAuthorizationData::AccessToken(access) => access.refresh_token_oid.as_deref(),
        _ => None,
    }
    .map(Uuid::parse_str)
    .transpose()
    .map_err(query_error("client_authorization.create"))?;
    if let Some(parent_oid) = family_refresh_oid {
        lock_refresh_family(transaction, parent_oid, client_oid, true).await?;
    }
    let client_id = lock_client(transaction, client_oid)
        .await?
        .map_err(query_error("client_authorization.create"))?;

    // Code redemption/refresh may have passed application validation before
    // a concurrent disable/re-enable cycle. Re-read their original records
    // while holding the client lock; never revive that withdrawn grant.
    let parent = match &record.data {
        ClientAuthorizationData::AccessToken(value) => value
            .refresh_token_oid
            .as_deref()
            .map(|id| (id, "refresh_token"))
            .or_else(|| {
                value
                    .authorization_code_oid
                    .as_deref()
                    .map(|id| (id, "authorization_code"))
            })
            .or_else(|| {
                value
                    .device_authorization_oid
                    .as_deref()
                    .map(|id| (id, "device_authorization"))
            }),
        ClientAuthorizationData::RefreshToken(value) => value
            .rotated_from
            .as_deref()
            .map(|id| (id, "refresh_token"))
            .or_else(|| {
                value
                    .authorization_code_oid
                    .as_deref()
                    .map(|id| (id, "authorization_code"))
            })
            .or_else(|| {
                value
                    .device_authorization_oid
                    .as_deref()
                    .map(|id| (id, "device_authorization"))
            }),
        _ => None,
    };
    if let Some((parent, parent_type)) = parent {
        let parent = Uuid::parse_str(parent).map_err(query_error("client_authorization.create"))?;
        let data_column = (
            client_authorization::Entity,
            ClientAuthorizationColumn::Data,
        );
        let live = ClientAuthorizationEntity::find()
            .select_only()
            .column(ClientAuthorizationColumn::Id)
            .filter(ClientAuthorizationColumn::Oid.eq(parent))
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
            .map_err(query_error("client_authorization.create"))?;
        if live.is_none() {
            return Err(query_failed(
                "client_authorization.create",
                LiveAuthorizationState::ParentInactive,
            ));
        }
    }

    let now = Timestamp::now();
    client_authorization::ActiveModel {
        id: Default::default(),
        oid: Set(record.oid),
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
    .map_err(query_error("client_authorization.create"))
}
