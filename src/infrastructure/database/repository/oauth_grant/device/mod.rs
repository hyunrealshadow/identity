//! Device authorization persistence (RFC 8628) on `client_authorization`.

use std::fmt::Display;

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    client::ClientOid,
    oauth_grant::{
        ClientAuthorization, ClientAuthorizationOid, ClientAuthorizationType,
        DeviceAuthorizationRequestData, GrantArtifactRepositoryError,
    },
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection,
    DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
    sea_query::{ExprTrait, SimpleExpr},
};

use super::{
    codec::{serialize_device_request, to_domain},
    query_failed,
};
use crate::database::{
    client_authorization_boundary::withdraw_artifacts,
    entity::{
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
    },
    query::json_text,
    repository::audit,
    repository::{
        authorization::lifecycle as authorization_lifecycle, client as client_authority, shared,
        shared::lock_resource_rows,
    },
    timestamp::ToDb,
};

pub(super) mod redemption;
pub(super) mod request_state;

const ACTIVE_USER_CODE_INDEX: &str = "idx_client_authorization_active_user_code";

fn device_request_type() -> String {
    ClientAuthorizationType::DeviceAuthorizationRequest.to_string()
}

fn device_authorization_type() -> String {
    ClientAuthorizationType::DeviceAuthorization.to_string()
}

fn device_query_failed(
    error: impl std::error::Error + Send + Sync + 'static,
) -> GrantArtifactRepositoryError {
    query_failed("oauth_grant.device", error)
}

fn transition_failed(error: impl Display) -> GrantArtifactRepositoryError {
    device_query_failed(DbErr::Type(error.to_string()))
}

fn json_field_equals(field: &str, value: &str) -> SimpleExpr {
    json_text(
        (
            client_authorization::Entity,
            ClientAuthorizationColumn::Data,
        ),
        field,
    )
    .eq(value)
}

fn json_field_is_null(field: &str) -> SimpleExpr {
    json_text(
        (
            client_authorization::Entity,
            ClientAuthorizationColumn::Data,
        ),
        field,
    )
    .is_null()
}

async fn withdraw_issued_tokens(
    transaction: &DatabaseTransaction,
    relations: impl IntoIterator<Item = ClientAuthorizationOid>,
) -> Result<(), GrantArtifactRepositoryError> {
    let relations = relations
        .into_iter()
        .map(|oid| oid.as_uuid().to_string())
        .collect::<Vec<_>>();
    withdraw_artifacts(
        transaction,
        Condition::all()
            .add(ClientAuthorizationColumn::Type.is_in([
                ClientAuthorizationType::AccessToken.to_string(),
                ClientAuthorizationType::RefreshToken.to_string(),
            ]))
            .add(
                json_text(
                    (
                        client_authorization::Entity,
                        ClientAuthorizationColumn::Data,
                    ),
                    "device_authorization_oid",
                )
                .is_in(relations),
            ),
    )
    .await
    .map_err(device_query_failed)
}

async fn lock_row<C: ConnectionTrait>(
    transaction: &C,
    oid: ClientAuthorizationOid,
) -> Result<Option<client_authorization::Model>, GrantArtifactRepositoryError> {
    let Some(candidate) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
        .one(transaction)
        .await
        .map_err(device_query_failed)?
    else {
        return Ok(None);
    };
    if !client_authority::lock_live_client(transaction, candidate.client_id)
        .await
        .map_err(device_query_failed)?
    {
        return Ok(None);
    }
    ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
        .lock_exclusive()
        .one(transaction)
        .await
        .map_err(device_query_failed)
}

async fn lock_live_client<C: ConnectionTrait>(
    transaction: &C,
    client_id: i64,
) -> Result<(), GrantArtifactRepositoryError> {
    if !client_authority::lock_live_client(transaction, client_id)
        .await
        .map_err(device_query_failed)?
    {
        return Err(device_query_failed(DbErr::RecordNotFound(
            "client is inactive".into(),
        )));
    }
    Ok(())
}

async fn lock_live_user<C: ConnectionTrait>(
    transaction: &C,
    user: UserOid,
) -> Result<(), GrantArtifactRepositoryError> {
    shared::lock_user_credentials(transaction, user)
        .await
        .map_err(device_query_failed)?;
    if !shared::lock_available_user(transaction, user)
        .await
        .map_err(device_query_failed)?
    {
        return Err(device_query_failed(DbErr::RecordNotFound(
            "user is inactive".into(),
        )));
    }
    Ok(())
}

async fn find_by_type(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
    type_: String,
) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
    let Some((model, Some(client_model))) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
        .filter(ClientAuthorizationColumn::Type.eq(type_))
        .inner_join(ClientEntity)
        .select_also(ClientEntity)
        .one(db)
        .await
        .map_err(device_query_failed)?
    else {
        return Ok(None);
    };

    to_domain(model, ClientOid::from_uuid(client_model.oid)).map(Some)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create_device_request"))]
pub(super) async fn create_device_request(
    db: &DatabaseConnection,
    client_oid: ClientOid,
    data: DeviceAuthorizationRequestData,
    expires_at: Timestamp,
) -> Result<ClientAuthorization, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    authorization_lifecycle::lock_authorization_issuance(&transaction)
        .await
        .map_err(device_query_failed)?;
    lock_resource_rows(&transaction, &data.resources)
        .await
        .map_err(device_query_failed)?;
    let client_model = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .one(&transaction)
        .await
        .map_err(device_query_failed)?
        .ok_or_else(|| {
            device_query_failed(DbErr::RecordNotFound(format!(
                "client {client_oid} not found"
            )))
        })?;

    let now = Timestamp::now();
    lock_live_client(&transaction, client_model.id).await?;
    ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Expired,
            SimpleExpr::Value(true.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .filter(ClientAuthorizationColumn::Type.eq(device_request_type()))
        .filter(json_field_equals("user_code", &data.user_code))
        .filter(ClientAuthorizationColumn::ExpiresAt.lte(now.to_db()))
        .filter(ClientAuthorizationColumn::Expired.eq(false))
        .filter(ClientAuthorizationColumn::CompletedAt.is_null())
        .filter(ClientAuthorizationColumn::RevokedAt.is_null())
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;

    let stored_data = serialize_device_request(&data)?;
    let model = client_authorization::ActiveModel {
        id: Default::default(),
        oid: Set(ClientAuthorizationOid::generate().as_uuid()),
        client_id: Set(client_model.id),
        r#type: Set(device_request_type()),
        data: Set(stored_data),
        expires_at: Set(expires_at.into()),
        completed_at: Set(None),
        revoked_at: Set(None),
        expired: Set(expires_at <= now),
        created_at: Set(now.into()),
        updated_at: Set(None),
    }
    .insert(&transaction)
    .await
    .map_err(|error| {
        if error.to_string().contains(ACTIVE_USER_CODE_INDEX) {
            GrantArtifactRepositoryError::UserCodeConflict
        } else {
            device_query_failed(error)
        }
    })?;
    transaction.commit().await.map_err(device_query_failed)?;

    to_domain(model, client_oid)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_device_request_by_oid"))]
pub(super) async fn find_device_request_by_oid(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
    find_by_type(db, oid, device_request_type()).await
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_device_request_by_device_code_digest"))]
pub(super) async fn find_device_request_by_device_code_digest(
    db: &DatabaseConnection,
    digest: &str,
) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
    let Some((model, Some(client_model))) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Type.eq(device_request_type()))
        .filter(json_field_equals("device_code_digest", digest))
        .inner_join(ClientEntity)
        .select_also(ClientEntity)
        .one(db)
        .await
        .map_err(device_query_failed)?
    else {
        return Ok(None);
    };

    to_domain(model, ClientOid::from_uuid(client_model.oid)).map(Some)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_active_device_request_by_user_code"))]
pub(super) async fn find_active_device_request_by_user_code(
    db: &DatabaseConnection,
    user_code: &str,
) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
    let Some((model, Some(client_model))) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Type.eq(device_request_type()))
        .filter(ClientAuthorizationColumn::CompletedAt.is_null())
        .filter(ClientAuthorizationColumn::RevokedAt.is_null())
        .filter(ClientAuthorizationColumn::Expired.eq(false))
        .filter(ClientAuthorizationColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .filter(json_field_is_null("claimed_login_oid"))
        .filter(json_field_equals("user_code", user_code))
        .order_by_desc(ClientAuthorizationColumn::CreatedAt)
        .inner_join(ClientEntity)
        .select_also(ClientEntity)
        .one(db)
        .await
        .map_err(device_query_failed)?
    else {
        return Ok(None);
    };

    to_domain(model, ClientOid::from_uuid(client_model.oid)).map(Some)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_device_authorization_by_oid"))]
pub(super) async fn find_device_authorization_by_oid(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
    find_by_type(db, oid, device_authorization_type()).await
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_device_authorization"))]
pub(super) async fn revoke_device_authorization(
    db: &DatabaseConnection,
    device_authorization_oid: ClientAuthorizationOid,
    revoked_at: Timestamp,
) -> Result<bool, GrantArtifactRepositoryError> {
    let device_uuid = device_authorization_oid.as_uuid();
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let result = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::RevokedAt,
            SimpleExpr::Value(Some(revoked_at.to_db()).into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(revoked_at.to_db()).into()),
        )
        .filter(
            Condition::all()
                .add(ClientAuthorizationColumn::Oid.eq(device_uuid))
                .add(ClientAuthorizationColumn::Type.eq(device_authorization_type()))
                .add(ClientAuthorizationColumn::RevokedAt.is_null()),
        )
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    let revoked = result.rows_affected == 1;
    if revoked {
        withdraw_issued_tokens(&transaction, [device_authorization_oid]).await?;
        audit::record(
            &transaction,
            AuditRecord::success(AuditAction::DeviceRevoke, device_uuid),
        )
        .await
        .map_err(device_query_failed)?;
    }
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(revoked)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "revoke_device_authorizations_for_user"))]
pub(super) async fn revoke_device_authorizations_for_user(
    db: &DatabaseConnection,
    user_oid: UserOid,
    revoked_at: Timestamp,
) -> Result<u64, GrantArtifactRepositoryError> {
    let user_uuid = user_oid.as_uuid();
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let revoked = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::RevokedAt,
            SimpleExpr::Value(Some(revoked_at.to_db()).into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(revoked_at.to_db()).into()),
        )
        .filter(
            Condition::all()
                .add(ClientAuthorizationColumn::Type.eq(device_authorization_type()))
                .add(ClientAuthorizationColumn::RevokedAt.is_null())
                .add(json_field_equals("user_oid", &user_uuid.to_string())),
        )
        .exec_with_returning(&transaction)
        .await
        .map_err(device_query_failed)?;
    withdraw_issued_tokens(
        &transaction,
        revoked
            .iter()
            .map(|relation| ClientAuthorizationOid::from_uuid(relation.oid)),
    )
    .await?;
    for relation in &revoked {
        audit::record(
            &transaction,
            AuditRecord::success(AuditAction::DeviceRevoke, relation.oid)
                .default_actor(AuditActor::user(user_uuid)),
        )
        .await
        .map_err(device_query_failed)?;
    }
    let count = revoked.len() as u64;
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(count)
}
