use std::error::Error;

use super::{
    codec::{parse_stored_authorization_request, serialize_stored_authorization_request},
    request_interaction::selection_update_condition,
};
use crate::database::timestamp::ToDb;
use crate::database::{
    entity::{
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
        resource::{Column as ResourceColumn, Entity as ResourceEntity},
        scope::{Column as ScopeColumn, Entity as ScopeEntity},
        user::{Column as UserColumn, Entity as UserEntity},
        user_client_consent,
        user_client_consent::{
            Column as UserClientConsentColumn, Entity as UserClientConsentEntity,
        },
    },
    repository::audit,
};
use identity_application::error::ErrorContext;
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use identity_domain::{
    client::ClientOid,
    oauth_grant::{
        ClientAuthorizationOid, ClientAuthorizationType, ConsentState,
        GrantArtifactRepositoryError, UserConsentRepositoryError,
    },
    protocol::{API_RESOURCE, ScopeSet},
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QuerySelect,
    QueryTrait, Set, TransactionTrait,
    sea_query::{OnConflict, SimpleExpr},
};
use uuid::Uuid;

fn consent_query_failed(
    operation: &'static str,
    error: impl Error + Send + Sync + 'static,
) -> UserConsentRepositoryError {
    UserConsentRepositoryError::QueryFailed(Box::new(ErrorContext::new(operation, error)))
}

fn consent_query_error<E: Error + Send + Sync + 'static>(
    operation: &'static str,
) -> impl FnOnce(E) -> UserConsentRepositoryError {
    move |error| consent_query_failed(operation, error)
}

fn map_artifact_error(error: GrantArtifactRepositoryError) -> UserConsentRepositoryError {
    match error {
        GrantArtifactRepositoryError::QueryFailed(source) => {
            UserConsentRepositoryError::QueryFailed(source)
        }
        GrantArtifactRepositoryError::CorruptedData(source) => {
            UserConsentRepositoryError::CorruptedData(source)
        }
        other => UserConsentRepositoryError::QueryFailed(Box::new(other)),
    }
}

fn scope_ids_cover(mut granted: Vec<i64>, mut requested: Vec<i64>) -> bool {
    granted.sort_unstable();
    granted.dedup();
    requested.sort_unstable();
    requested.dedup();

    requested
        .iter()
        .all(|scope_id| granted.binary_search(scope_id).is_ok())
}

fn scope_ownership(resources: &[String]) -> Condition {
    let targets = if resources.is_empty() {
        vec![API_RESOURCE.to_owned()]
    } else {
        resources.to_vec()
    };
    Condition::any().add(ScopeColumn::ResourceId.is_null()).add(
        ScopeColumn::ResourceId.in_subquery(
            ResourceEntity::find()
                .select_only()
                .column(ResourceColumn::Id)
                .filter(ResourceColumn::Uri.is_in(targets))
                .filter(ResourceColumn::Enabled.eq(true))
                .into_query(),
        ),
    )
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "record_authorization_request_consent"))]
pub(super) async fn record_authorization_request_consent(
    db: &DatabaseConnection,
    oid: ClientAuthorizationOid,
    consent_state: ConsentState,
    decided_at: Timestamp,
) -> Result<bool, UserConsentRepositoryError> {
    const OPERATION: &str = "oauth_grant.record_authorization_request_consent";
    let Some(model) = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
        .one(db)
        .await
        .map_err(consent_query_error(OPERATION))?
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

    let mut stored =
        parse_stored_authorization_request(model.data.clone()).map_err(map_artifact_error)?;
    if stored.interaction.consent_state != ConsentState::Pending {
        return Ok(false);
    }
    let decided_by = stored
        .interaction
        .selected_user_oid
        .map(|oid| oid.as_uuid());

    let grant = if consent_state == ConsentState::Approved {
        let user_oid = stored
            .interaction
            .selected_user_oid
            .ok_or_else(|| {
                consent_query_failed(
                    OPERATION,
                    DbErr::Type("approved consent has no selected user".into()),
                )
            })?
            .as_uuid();
        let scope = ScopeSet::parse_for_resources(&stored.request.scope, &stored.request.resources)
            .map_err(consent_query_error(OPERATION))?;
        Some((user_oid, scope, stored.request.resources.clone()))
    } else {
        None
    };

    stored.interaction.consent_state = consent_state;
    stored.interaction.consent_decided_at = Some(decided_at.to_string());

    let now = Timestamp::now();
    let stored_data =
        serialize_stored_authorization_request(&stored).map_err(map_artifact_error)?;
    let transaction = db.begin().await.map_err(consent_query_error(OPERATION))?;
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
        .exec(&transaction)
        .await
        .map_err(consent_query_error(OPERATION))?;

    if result.rows_affected != 1 {
        return Ok(false);
    }

    if let Some((user_oid, requested_scope, resources)) = grant {
        let user_id = UserEntity::find()
            .select_only()
            .column(UserColumn::Id)
            .filter(UserColumn::Oid.eq(user_oid))
            .into_tuple::<i64>()
            .one(&transaction)
            .await
            .map_err(consent_query_error(OPERATION))?
            .ok_or_else(|| {
                consent_query_failed(
                    OPERATION,
                    DbErr::RecordNotFound(format!("user {user_oid} not found")),
                )
            })?;
        let requested_scope_names = requested_scope.names();
        let mut scope_ids = ScopeEntity::find()
            .select_only()
            .column(ScopeColumn::Id)
            .filter(ScopeColumn::Code.is_in(requested_scope_names.iter().copied()))
            .filter(ScopeColumn::Enabled.eq(true))
            .filter(scope_ownership(&resources))
            .into_tuple::<i64>()
            .all(&transaction)
            .await
            .map_err(consent_query_error(OPERATION))?;
        scope_ids.sort_unstable();
        scope_ids.dedup();
        if scope_ids.len() != requested_scope_names.len() {
            return Err(consent_query_failed(
                OPERATION,
                DbErr::RecordNotFound("one or more consent scopes were not found".to_owned()),
            ));
        }
        let grants = scope_ids
            .into_iter()
            .map(|scope_id| user_client_consent::ActiveModel {
                scope_id: Set(scope_id),
                user_id: Set(user_id),
                client_id: Set(model.client_id),
                approved_at: Set(decided_at.into()),
                ..Default::default()
            });
        UserClientConsentEntity::insert_many(grants)
            .on_conflict(
                OnConflict::columns([
                    UserClientConsentColumn::UserId,
                    UserClientConsentColumn::ClientId,
                    UserClientConsentColumn::ScopeId,
                ])
                .update_column(UserClientConsentColumn::ApprovedAt)
                .to_owned(),
            )
            .exec(&transaction)
            .await
            .map_err(consent_query_error(OPERATION))?;
    }

    let client_oid = ClientEntity::find_by_id(model.client_id)
        .select_only()
        .column(ClientColumn::Oid)
        .into_tuple::<Uuid>()
        .one(&transaction)
        .await
        .map_err(consent_query_error(OPERATION))?;
    let action = if consent_state == ConsentState::Approved {
        AuditAction::ConsentGrant
    } else {
        AuditAction::ConsentDeny
    };
    let mut record = AuditRecord::success(action, client_oid);
    if let Some(user_oid) = decided_by {
        record = record.default_actor(AuditActor::user(user_oid));
    }
    if let Some(client_oid) = client_oid {
        record = record.client(client_oid);
    }
    audit::record(&transaction, record)
        .await
        .map_err(consent_query_error(OPERATION))?;
    transaction
        .commit()
        .await
        .map_err(consent_query_error(OPERATION))?;
    Ok(true)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "has_user_consent"))]
pub(super) async fn has_user_consent(
    db: &DatabaseConnection,
    user_oid: UserOid,
    client_oid: ClientOid,
    requested_scope: &ScopeSet,
    resources: &[String],
) -> Result<bool, UserConsentRepositoryError> {
    const OPERATION: &str = "oauth_grant.has_user_consent";
    let Some(user) = UserEntity::find()
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .one(db)
        .await
        .map_err(consent_query_error(OPERATION))?
    else {
        return Ok(false);
    };
    let Some(client) = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .one(db)
        .await
        .map_err(consent_query_error(OPERATION))?
    else {
        return Ok(false);
    };
    let requested_scope_names = requested_scope.names();
    let mut requested_scope_ids = ScopeEntity::find()
        .select_only()
        .column(ScopeColumn::Id)
        .filter(ScopeColumn::Code.is_in(requested_scope_names.iter().copied()))
        .filter(ScopeColumn::Enabled.eq(true))
        .filter(scope_ownership(resources))
        .into_tuple::<i64>()
        .all(db)
        .await
        .map_err(consent_query_error(OPERATION))?;
    requested_scope_ids.sort_unstable();
    requested_scope_ids.dedup();
    if requested_scope_ids.len() != requested_scope_names.len() {
        return Ok(false);
    }

    let granted_scope_ids = UserClientConsentEntity::find()
        .select_only()
        .column(UserClientConsentColumn::ScopeId)
        .filter(UserClientConsentColumn::UserId.eq(user.id))
        .filter(UserClientConsentColumn::ClientId.eq(client.id))
        .into_tuple::<i64>()
        .all(db)
        .await
        .map_err(consent_query_error(OPERATION))?;
    Ok(scope_ids_cover(granted_scope_ids, requested_scope_ids))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_consented_scope_names"))]
pub(super) async fn user_consented_scope_names(
    db: &DatabaseConnection,
    user_oid: UserOid,
    client_oid: ClientOid,
    resources: &[String],
) -> Result<Vec<String>, UserConsentRepositoryError> {
    UserClientConsentEntity::find()
        .select_only()
        .column(ScopeColumn::Code)
        .inner_join(UserEntity)
        .inner_join(ClientEntity)
        .inner_join(ScopeEntity)
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ScopeColumn::Enabled.eq(true))
        .filter(scope_ownership(resources))
        .into_tuple::<String>()
        .all(db)
        .await
        .map_err(consent_query_error(
            "oauth_grant.user_consented_scope_names",
        ))
}

#[cfg(test)]
mod tests {
    use super::scope_ids_cover;
    #[test]
    fn consent_scope_comparison_sorts_deduplicates_and_accepts_subsets() {
        assert!(scope_ids_cover(vec![3, 1, 2, 2], vec![2, 1, 1]));
        assert!(!scope_ids_cover(vec![3, 1, 1], vec![1, 2]));
    }
}
