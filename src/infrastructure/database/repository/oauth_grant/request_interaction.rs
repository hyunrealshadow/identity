use super::{
    codec::{parse_stored_authorization_request, serialize_stored_authorization_request},
    query_error,
};
use crate::database::entity::{
    client_authorization,
    client_authorization::{
        Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
    },
};
use crate::database::repository::audit;
use crate::database::timestamp::ToDb;
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    authentication::SessionOid,
    client::ClientOid,
    oauth_grant::{
        ClientAuthorizationOid, ClientAuthorizationType, GrantArtifactRepositoryError,
        SelectionSource,
    },
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait, QueryFilter,
    TransactionTrait, sea_query::SimpleExpr,
};

pub(super) fn selection_update_condition(
    model: &client_authorization::Model,
    now: Timestamp,
) -> Condition {
    let mut condition = Condition::all()
        .add(ClientAuthorizationColumn::Oid.eq(model.oid))
        .add(
            ClientAuthorizationColumn::Type
                .eq(ClientAuthorizationType::AuthorizationRequest.to_string()),
        )
        .add(ClientAuthorizationColumn::CompletedAt.is_null())
        .add(ClientAuthorizationColumn::RevokedAt.is_null())
        .add(ClientAuthorizationColumn::ExpiresAt.gt(now.to_db()));

    condition = if let Some(updated_at) = model.updated_at {
        condition.add(ClientAuthorizationColumn::UpdatedAt.eq(updated_at))
    } else {
        condition.add(ClientAuthorizationColumn::UpdatedAt.is_null())
    };

    condition
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_authorization_request_selection"))]
pub(super) async fn update_authorization_request_selection(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
    session_oid: SessionOid,
    user_oid: UserOid,
    protected_session_id: Option<String>,
    source: SelectionSource,
) -> Result<bool, GrantArtifactRepositoryError> {
    let Some(model) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
        .one(db)
        .await
        .map_err(query_error(
            "oauth_grant.update_authorization_request_selection",
        ))?
    else {
        return Ok(false);
    };

    if model.r#type != ClientAuthorizationType::AuthorizationRequest.to_string()
        || model.completed_at.is_some()
        || model.revoked_at.is_some()
        || model.expires_at.instant() <= Timestamp::now()
    {
        return Ok(false);
    }

    let mut stored = parse_stored_authorization_request(model.data.clone())?;
    if !source.can_replace(stored.interaction.selection_source) {
        return Ok(false);
    }

    stored.interaction.selected_session_oid = Some(session_oid);
    stored.interaction.selected_protected_session_id = protected_session_id;
    stored.interaction.selected_user_oid = Some(user_oid);
    stored.interaction.selection_source = Some(source);

    let now = Timestamp::now();
    let stored_data = serialize_stored_authorization_request(&stored)?;
    let result = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::Data,
            SimpleExpr::Value(stored_data.into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .filter(selection_update_condition(&model, now))
        .exec(db)
        .await
        .map_err(query_error(
            "oauth_grant.update_authorization_request_selection",
        ))?;

    Ok(result.rows_affected == 1)
}

/// Marks a live, pending authorization request completed.
async fn complete_request<C: ConnectionTrait>(
    conn: &C,
    oid: ClientAuthorizationOid,
    completed_at: Timestamp,
) -> Result<bool, DbErr> {
    let now = Timestamp::now();
    let result = ClientAuthorizationEntity::update_many()
        .col_expr(
            ClientAuthorizationColumn::CompletedAt,
            SimpleExpr::Value(Some(completed_at.to_db()).into()),
        )
        .col_expr(
            ClientAuthorizationColumn::UpdatedAt,
            SimpleExpr::Value(Some(now.to_db()).into()),
        )
        .filter(
            Condition::all()
                .add(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
                .add(
                    ClientAuthorizationColumn::Type
                        .eq(ClientAuthorizationType::AuthorizationRequest.to_string()),
                )
                .add(ClientAuthorizationColumn::CompletedAt.is_null())
                .add(ClientAuthorizationColumn::RevokedAt.is_null())
                .add(ClientAuthorizationColumn::ExpiresAt.gt(now.to_db())),
        )
        .exec(conn)
        .await?;
    Ok(result.rows_affected == 1)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "mark_authorization_request_completed"))]
pub(super) async fn mark_authorization_request_completed(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
    completed_at: Timestamp,
) -> Result<bool, GrantArtifactRepositoryError> {
    complete_request(db, oid, completed_at)
        .await
        .map_err(query_error(
            "oauth_grant.mark_authorization_request_completed",
        ))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "complete_authorization_request_with_existing_session"))]
pub(super) async fn complete_authorization_request_with_existing_session(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
    completed_at: Timestamp,
    user_oid: UserOid,
    client_oid: ClientOid,
) -> Result<bool, GrantArtifactRepositoryError> {
    const OPERATION: &str = "oauth_grant.complete_authorization_request_with_existing_session";
    let transaction = db.begin().await.map_err(query_error(OPERATION))?;
    if !complete_request(&transaction, oid, completed_at)
        .await
        .map_err(query_error(OPERATION))?
    {
        return Ok(false);
    }
    audit::record(
        &transaction,
        AuditRecord::success(AuditAction::SessionReuse, client_oid.as_uuid())
            .default_actor(AuditActor::user(user_oid.as_uuid()))
            .client(client_oid.as_uuid()),
    )
    .await
    .map_err(query_error(OPERATION))?;
    transaction.commit().await.map_err(query_error(OPERATION))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use identity_domain::oauth_grant::SelectionSource;

    #[test]
    fn reauthentication_cannot_be_replaced_by_another_selection_flow() {
        assert!(
            !SelectionSource::AccountPicker.can_replace(Some(SelectionSource::Reauthentication))
        );
        assert!(!SelectionSource::FreshLogin.can_replace(Some(SelectionSource::Reauthentication)));
        assert!(
            SelectionSource::Reauthentication.can_replace(Some(SelectionSource::Reauthentication))
        );
    }
}
