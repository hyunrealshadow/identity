//! Consuming an approved request and issuing its tokens in the same transaction.

use super::{
    device_authorization_type, device_query_failed, device_request_type, lock_live_user, lock_row,
    transition_failed,
};
use crate::database::timestamp::ToDb;
use crate::database::{
    entity::{
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
    },
    repository::{
        authorization::lifecycle as authorization_lifecycle,
        client as client_authority,
        oauth_grant::codec::{parse_device_request, request_data_with_markers, serialize_data},
        shared::lock_resource_rows,
    },
};
use identity_domain::oauth_grant::{
    ClientAuthorizationData, ClientAuthorizationOid, DeviceConsumeOutcome,
    GrantArtifactRepositoryError, PreparedAuthorizationRecord,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QuerySelect, Set, TransactionTrait, sea_query::SimpleExpr,
};

async fn insert_record<C: ConnectionTrait>(
    transaction: &C,
    client_id: i64,
    record: &PreparedAuthorizationRecord,
    now: Timestamp,
) -> Result<(), GrantArtifactRepositoryError> {
    let type_ = record.data.authorization_type();
    let data = serialize_data(&record.data)?;
    client_authorization::ActiveModel {
        id: Default::default(),
        oid: Set(record.oid.as_uuid()),
        client_id: Set(client_id),
        r#type: Set(type_.to_string()),
        data: Set(data),
        expires_at: Set(record.expires_at.into()),
        completed_at: Set(None),
        revoked_at: Set(None),
        expired: Set(record.expires_at <= now),
        created_at: Set(now.into()),
        updated_at: Set(None),
    }
    .insert(transaction)
    .await
    .map_err(device_query_failed)?;

    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "consume_device_request_with_tokens"))]
pub(in crate::database::repository::oauth_grant) async fn consume_device_request_with_tokens(
    db: &DatabaseConnection,
    request_oid: ClientAuthorizationOid,
    records: Vec<PreparedAuthorizationRecord>,
    now: Timestamp,
) -> Result<DeviceConsumeOutcome, GrantArtifactRepositoryError> {
    let transaction = db.begin().await.map_err(device_query_failed)?;
    authorization_lifecycle::lock_authorization_issuance(&transaction)
        .await
        .map_err(device_query_failed)?;
    let mut target_resources = Vec::new();
    for record in &records {
        match &record.data {
            ClientAuthorizationData::AccessToken(data) => {
                target_resources.extend(data.resources.iter().cloned());
            }
            ClientAuthorizationData::RefreshToken(data) => {
                target_resources.extend(data.resources.iter().cloned());
            }
            _ => {}
        }
    }
    lock_resource_rows(&transaction, &target_resources)
        .await
        .map_err(device_query_failed)?;
    let user_oid = records
        .iter()
        .find_map(|record| match &record.data {
            ClientAuthorizationData::AccessToken(data) => data.user_oid,
            ClientAuthorizationData::RefreshToken(data) => Some(data.user_oid),
            _ => None,
        })
        .ok_or_else(|| transition_failed("device token subject is missing"))?;
    lock_live_user(&transaction, user_oid).await?;
    let Some(model) = lock_row(&transaction, request_oid).await? else {
        return Ok(DeviceConsumeOutcome::NotRedeemable);
    };
    if model.r#type != device_request_type()
        || model.completed_at.is_some()
        || model.revoked_at.is_some()
        || model.expires_at.instant() <= now
    {
        return Ok(DeviceConsumeOutcome::NotRedeemable);
    }

    let mut request = parse_device_request(model.data.clone())?;
    if request
        .approval
        .as_ref()
        .is_none_or(|approval| approval.user_oid != user_oid)
    {
        return Ok(DeviceConsumeOutcome::NotRedeemable);
    }
    if !request.is_approved() {
        return Ok(DeviceConsumeOutcome::NotRedeemable);
    }
    let Some(relation_oid) = request.device_authorization_oid else {
        return Ok(DeviceConsumeOutcome::NotRedeemable);
    };

    let Some(relation) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(relation_oid.as_uuid()))
        .filter(ClientAuthorizationColumn::Type.eq(device_authorization_type()))
        .lock_exclusive()
        .one(&transaction)
        .await
        .map_err(device_query_failed)?
    else {
        return Ok(DeviceConsumeOutcome::AuthorizationRevoked);
    };
    if relation.revoked_at.is_some() || relation.expires_at.instant() <= now {
        return Ok(DeviceConsumeOutcome::AuthorizationRevoked);
    }
    request.consume().map_err(transition_failed)?;
    let data = request_data_with_markers(&model.data, &request)?;
    ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Data,
            SimpleExpr::Value(data.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::CompletedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .filter(ClientAuthorizationColumn::Oid.eq(request_oid.as_uuid()))
        .exec(&transaction)
        .await
        .map_err(device_query_failed)?;

    if !client_authority::lock_live_client(&transaction, model.client_id)
        .await
        .map_err(device_query_failed)?
    {
        return Ok(DeviceConsumeOutcome::AuthorizationRevoked);
    }
    for record in &records {
        insert_record(&transaction, model.client_id, record, now).await?;
    }
    transaction.commit().await.map_err(device_query_failed)?;

    Ok(DeviceConsumeOutcome::Consumed)
}
