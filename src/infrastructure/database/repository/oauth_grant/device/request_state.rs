//! Atomic request transitions: login claim, polling schedule, and approval or denial.

use super::{
    device_authorization_type, device_query_failed, device_request_type, lock_live_user, lock_row,
    transition_failed,
};
use crate::database::timestamp::{DbTimestamp, ToDb};
use crate::database::{
    entity::{
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
        login::{Column as LoginColumn, Entity as LoginEntity},
        session::{Column as SessionColumn, Entity as SessionEntity},
    },
    repository::audit,
    repository::{
        authorization::lifecycle as authorization_lifecycle,
        oauth_grant::codec::{
            parse_device_request, request_data_with_markers, serialize_device_authorization,
        },
        shared::lock_resource_rows,
    },
};
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use identity_domain::{
    authentication::{LoginOid, SessionOid},
    oauth_grant::{
        ClientAuthorizationOid, DeviceAuthorizationApproval, DeviceAuthorizationData,
        DevicePollOutcome, GrantArtifactRepositoryError, SLOW_DOWN_INCREMENT_SECONDS,
    },
    protocol::ScopeSet,
    user::UserOid,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect, Set,
    TransactionTrait,
    sea_query::{Expr, SimpleExpr},
};

pub(in crate::database::repository::oauth_grant) async fn claim_device_request(
    db: &DatabaseConnection,
    request_oid: ClientAuthorizationOid,
    login_oid: LoginOid,
    session_oid: SessionOid,
    now: Timestamp,
) -> Result<bool, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let Some(request) = lock_row(&transaction, request_oid).await? else {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    };
    if request.r#type != device_request_type()
        || request.revoked_at.is_some()
        || request.expires_at <= now.to_db()
        || request.completed_at.is_some()
    {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    }
    let mut data = parse_device_request(request.data.clone())?;
    if !data.is_pending() || data.claimed_login_oid.is_some_and(|oid| oid != login_oid) {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    }
    let Some(login) = LoginEntity::find()
        .filter(LoginColumn::Oid.eq(login_oid.as_uuid()))
        .lock_exclusive()
        .one(&transaction)
        .await
        .map_err(device_query_failed)?
    else {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    };
    if login.client_authorization_id != request.id
        || login.client_id != request.client_id
        || login.expires_at <= now.to_db()
        || !matches!(
            login.status.as_str(),
            "created" | "identifier_verified" | "authenticated"
        )
    {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    }
    let Some(session) = SessionEntity::find()
        .filter(SessionColumn::Oid.eq(session_oid.as_uuid()))
        .filter(SessionColumn::Status.eq("active"))
        .filter(SessionColumn::RevokedAt.is_null())
        .filter(SessionColumn::ExpiresAt.gt(now.to_db()))
        .one(&transaction)
        .await
        .map_err(device_query_failed)?
    else {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    };
    if data.claimed_login_oid.is_some() {
        let same = login.session_id == Some(session.id) && login.user_id == Some(session.user_id);
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(same);
    }
    if login.status == "authenticated"
        && (login.session_id != Some(session.id) || login.user_id != Some(session.user_id))
    {
        transaction.rollback().await.map_err(device_query_failed)?;
        return Ok(false);
    }
    LoginEntity::update_many()
        .col_expr(LoginColumn::SessionId, Expr::value(session.id))
        .col_expr(LoginColumn::UserId, Expr::value(session.user_id))
        .col_expr(LoginColumn::Status, Expr::value("authenticated"))
        .col_expr(LoginColumn::Acr, Expr::value(session.acr))
        .col_expr(LoginColumn::UpdatedAt, Expr::value(now.to_db()))
        .filter(LoginColumn::Id.eq(login.id))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    data.claimed_login_oid = Some(login_oid);
    let data = request_data_with_markers(&request.data, &data)?;
    ClientAuthorizationEntity::update_many()
        .col_expr(ClientAuthorizationColumn::Data, Expr::value(data))
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            Expr::value(now.to_db()),
        )
        .filter(ClientAuthorizationColumn::Id.eq(request.id))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    transaction.commit().await.map_err(device_query_failed)?;
    Ok(true)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "record_device_poll"))]
pub(in crate::database::repository::oauth_grant) async fn record_device_poll(
    db: &DatabaseConnection,
    request_oid: ClientAuthorizationOid,
    polled_at: Timestamp,
) -> Result<DevicePollOutcome, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let Some(model) = lock_row(&transaction, request_oid).await? else {
        return Ok(DevicePollOutcome::NotPollable);
    };
    if model.r#type != device_request_type()
        || model.completed_at.is_some()
        || model.revoked_at.is_some()
        || model.expires_at.instant() <= polled_at
    {
        return Ok(DevicePollOutcome::NotPollable);
    }

    let mut request = parse_device_request(model.data.clone())?;
    if !(request.is_pending() || request.is_approved()) {
        return Ok(DevicePollOutcome::NotPollable);
    }

    let effective_interval = SignedDuration::from_secs(request.effective_interval_seconds());
    let too_frequent = request
        .last_polled_at
        .is_some_and(|last_polled_at| polled_at < last_polled_at + effective_interval);

    let outcome = if too_frequent {
        request.slow_down_seconds = request
            .slow_down_seconds
            .saturating_add(SLOW_DOWN_INCREMENT_SECONDS);
        DevicePollOutcome::TooFrequent
    } else {
        request.last_polled_at = Some(polled_at);
        DevicePollOutcome::Accepted
    };

    let data = request_data_with_markers(&model.data, &request)?;
    ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Data,
            SimpleExpr::Value(data.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(polled_at.to_db()).into()),
        )
        .filter(ClientAuthorizationColumn::Oid.eq(request_oid.as_uuid()))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(outcome)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "approve_device_request"))]
pub(in crate::database::repository::oauth_grant) async fn approve_device_request(
    db: &DatabaseConnection,
    request_oid: ClientAuthorizationOid,
    approval: DeviceAuthorizationApproval,
    decided_at: Timestamp,
) -> Result<Option<ClientAuthorizationOid>, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let user_oid = approval.user_oid;
    authorization_lifecycle::lock_authorization_issuance(&transaction)
        .await
        .map_err(device_query_failed)?;
    if let Some(initial) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(request_oid.as_uuid()))
        .filter(ClientAuthorizationColumn::Type.eq(device_request_type()))
        .one(&transaction)
        .await
        .map_err(device_query_failed)?
    {
        let initial_request = parse_device_request(initial.data)?;
        lock_resource_rows(&transaction, &initial_request.resources)
            .await
            .map_err(device_query_failed)?;
    }
    lock_live_user(&transaction, user_oid).await?;
    let Some(model) = lock_row(&transaction, request_oid).await? else {
        return Ok(None);
    };
    if model.r#type != device_request_type()
        || model.completed_at.is_some()
        || model.revoked_at.is_some()
        || model.expires_at.instant() <= decided_at
    {
        return Ok(None);
    }

    let mut request = parse_device_request(model.data.clone())?;
    if !request.is_pending() {
        return Ok(None);
    }
    let requested_scope = ScopeSet::parse_for_resources(&request.scope, &request.resources)
        .map_err(device_query_failed)?;
    let approved_scope =
        ScopeSet::parse_for_resources(&approval.approved_scope, &request.resources)
            .map_err(device_query_failed)?;
    if !requested_scope.covers(&approved_scope) {
        return Err(GrantArtifactRepositoryError::ScopeNotGrantable);
    }

    let relation_oid = approval.device_authorization_oid;
    let relation = DeviceAuthorizationData {
        resources: request.resources.clone(),
        scope: approval.approved_scope.clone(),
        user_oid: approval.user_oid,
        auth_time: approval.auth_time,
        acr: approval.acr,
        amr: approval.amr.clone(),
        request_oid,
        approved_at: decided_at,
    };
    let relation_data = serialize_device_authorization(&relation)?;
    client_authorization::ActiveModel {
        id: Default::default(),
        oid: Set(relation_oid.as_uuid()),
        client_id: Set(model.client_id),
        r#type: Set(device_authorization_type()),
        data: Set(relation_data),
        expires_at: Set(DbTimestamp::NEVER),
        completed_at: Set(None),
        revoked_at: Set(None),
        expired: Set(false),
        created_at: Set(decided_at.into()),
        updated_at: Set(None),
    }
    .insert(&transaction)
    .await
    .map_err(device_query_failed)?;

    request
        .approve(approval, decided_at)
        .map_err(transition_failed)?;
    let data = request_data_with_markers(&model.data, &request)?;
    ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Data,
            SimpleExpr::Value(data.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(decided_at.to_db()).into()),
        )
        .filter(ClientAuthorizationColumn::Oid.eq(request_oid.as_uuid()))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    audit::record(
        &transaction,
        AuditRecord::success(AuditAction::DeviceApprove, relation_oid.as_uuid())
            .default_actor(AuditActor::user(user_oid.as_uuid())),
    )
    .await
    .map_err(device_query_failed)?;
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(Some(relation_oid))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "deny_device_request"))]
pub(in crate::database::repository::oauth_grant) async fn deny_device_request(
    db: &DatabaseConnection,
    request_oid: ClientAuthorizationOid,
    user_oid: UserOid,
    decided_at: Timestamp,
) -> Result<bool, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    let Some(model) = lock_row(&transaction, request_oid).await? else {
        return Ok(false);
    };
    if model.r#type != device_request_type()
        || model.completed_at.is_some()
        || model.revoked_at.is_some()
        || model.expires_at.instant() <= decided_at
    {
        return Ok(false);
    }

    let mut request = parse_device_request(model.data.clone())?;
    if request.deny(user_oid, decided_at).is_err() {
        return Ok(false);
    }

    let data = request_data_with_markers(&model.data, &request)?;
    ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Data,
            SimpleExpr::Value(data.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(decided_at.to_db()).into()),
        )
        .filter(ClientAuthorizationColumn::Oid.eq(request_oid.as_uuid()))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;
    audit::record(
        &transaction,
        AuditRecord::success(AuditAction::DeviceDeny, request_oid.as_uuid())
            .default_actor(AuditActor::user(user_oid.as_uuid())),
    )
    .await
    .map_err(device_query_failed)?;
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(true)
}
