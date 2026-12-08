use crate::database::{
    entity::{
        client::Entity as ClientEntity,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
            Model as ClientAuthorizationModel,
        },
    },
    repository::client_authorization_query as query,
};
use async_trait::async_trait;
use identity_application::error::ErrorContext;
use identity_domain::{
    authentication::SessionOid,
    client::model::ClientOid,
    client_authorization::{
        AccessTokenPrincipal, ClientAuthorization, ClientAuthorizationData,
        ClientAuthorizationRepository, ClientAuthorizationRepositoryError, ClientAuthorizationType,
        ConsentState, PreparedAuthorizationRecord, PushedAuthorizationRequestData, RefreshRotation,
        SelectionSource, SpentRefreshToken,
    },
    openid_connect::ScopeSet,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection, EntityTrait,
    FromQueryResult, QueryFilter, TransactionTrait,
};
use serde_json::from_value;
use std::error::Error;
use uuid::Uuid;

mod consent;
mod issuance;
mod mapping;
mod refresh_rotation;
mod request_interaction;
mod token_revocation;

/// Internal reasons why the authoritative live state rejects issuance. These
/// are mapped by callers to stable protocol/`AppError` codes and never expose
/// SQL or subject details.
// Each variant names the live object that is no longer usable.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, thiserror::Error)]
enum LiveAuthorizationState {
    #[error("client management policy is unavailable or disabled")]
    ClientInactive,
    #[error("a target resource is disabled or no longer exists")]
    ResourceInactive,
    #[error("user is disabled or locked")]
    UserInactive,
    #[error("session is not active or does not belong to the subject")]
    SessionInactive,
    #[error("the parent authorization was revoked or expired")]
    ParentInactive,
}

pub(super) use mapping::{serialize_data, to_domain};

fn query_failed(
    operation: &'static str,
    error: impl Error + Send + Sync + 'static,
) -> ClientAuthorizationRepositoryError {
    ClientAuthorizationRepositoryError::QueryFailed(Box::new(ErrorContext::new(operation, error)))
}

fn query_error<E: Error + Send + Sync + 'static>(
    operation: &'static str,
) -> impl FnOnce(E) -> ClientAuthorizationRepositoryError {
    move |error| query_failed(operation, error)
}

/// Extract the human subject that must be checked for live state. Machine
/// access tokens have an explicit client principal and carry no user OID; this
/// function never invents one.
fn subject_user_oid(
    data: &ClientAuthorizationData,
) -> Result<Option<Uuid>, ClientAuthorizationRepositoryError> {
    let raw = match data {
        ClientAuthorizationData::AuthorizationCode(data) => Some(data.user_oid.as_str()),
        ClientAuthorizationData::AccessToken(data) => {
            if data.principal == AccessTokenPrincipal::Client {
                None
            } else {
                data.user_oid.as_deref()
            }
        }
        ClientAuthorizationData::RefreshToken(data) => Some(data.user_oid.as_str()),
        ClientAuthorizationData::DeviceAuthorization(data) => Some(data.user_oid.as_str()),
        _ => None,
    };
    raw.map(|value| {
        Uuid::parse_str(value).map_err(|error| query_failed("client_authorization.create", error))
    })
    .transpose()
}

/// The actual API-resource targets serialized with an artifact. These are the
/// same URIs used for the JWT audience/scope decision at issuance; the list is
/// never derived from a client ID or an optimistic-lock version. Queued
/// authorization requests carry the list under their nested request document.
fn target_resource_uris(data: &ClientAuthorizationData) -> Vec<String> {
    match data {
        ClientAuthorizationData::AuthorizationCode(data) => data.resources.clone(),
        ClientAuthorizationData::AccessToken(data) => data.resources.clone(),
        ClientAuthorizationData::RefreshToken(data) => data.resources.clone(),
        ClientAuthorizationData::DeviceAuthorizationRequest(data) => data.resources.clone(),
        ClientAuthorizationData::DeviceAuthorization(data) => data.resources.clone(),
        ClientAuthorizationData::PushedAuthorizationRequest(data) => {
            data.parameters.resources.clone()
        }
        ClientAuthorizationData::AuthorizationRequest(data) => data.request.resources.clone(),
        ClientAuthorizationData::RegistrationAccessToken(_) => Vec::new(),
    }
}

pub struct ClientAuthorizationRepositoryImpl {
    db: DatabaseConnection,
}

impl ClientAuthorizationRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

/// Marks one batch of expired authorizations without deleting their records.
/// The caller repeats until fewer than the batch limit were updated.
pub(crate) async fn expire_due_authorizations_batch(
    db: &DatabaseConnection,
) -> Result<u64, ErrorContext> {
    Ok(db
        .execute(&query::expiration_batch())
        .await
        .map_err(|error| {
            ErrorContext::new(
                "client_authorization.expire_due_authorizations_batch",
                error,
            )
        })?
        .rows_affected())
}

#[async_trait]
impl ClientAuthorizationRepository for ClientAuthorizationRepositoryImpl {
    async fn consume_pushed_authorization_request(
        &self,
        digest: &str,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<Option<PushedAuthorizationRequestData>, ClientAuthorizationRepositoryError> {
        let row = ClientAuthorizationModel::find_by_statement(
            DatabaseBackend::Postgres.build(&query::consume_par(digest, client_oid.as_uuid(), now)),
        )
        .one(&self.db)
        .await
        .map_err(query_error(
            "client_authorization.consume_pushed_authorization_request",
        ))?;
        row.map(|row| {
            from_value::<PushedAuthorizationRequestData>(row.data).map_err(query_error(
                "client_authorization.consume_pushed_authorization_request",
            ))
        })
        .transpose()
    }
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create"))]
    async fn create(
        &self,
        client_oid: ClientOid,
        data: ClientAuthorizationData,
        expires_at: Timestamp,
    ) -> Result<ClientAuthorization, ClientAuthorizationRepositoryError> {
        let transaction = self
            .db
            .begin()
            .await
            .map_err(query_error("client_authorization.create"))?;
        let record = PreparedAuthorizationRecord {
            oid: Uuid::new_v4(),
            data,
            expires_at,
        };
        issuance::lock_subject(
            &transaction,
            &record.data,
            &target_resource_uris(&record.data),
        )
        .await?
        .map_err(query_error("client_authorization.create"))?;
        let model = issuance::insert(&transaction, client_oid, record).await?;
        transaction
            .commit()
            .await
            .map_err(query_error("client_authorization.create"))?;
        to_domain(model, client_oid)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    async fn find_by_oid(
        &self,
        oid: Uuid,
    ) -> Result<Option<ClientAuthorization>, ClientAuthorizationRepositoryError> {
        let Some((request_model, Some(client_model))) = ClientAuthorizationEntity::find()
            .filter(ClientAuthorizationColumn::Oid.eq(oid))
            .inner_join(ClientEntity)
            .select_also(ClientEntity)
            .one(&self.db)
            .await
            .map_err(query_error("client_authorization.find_by_oid"))?
        else {
            return Ok(None);
        };

        Ok(Some(to_domain(
            request_model,
            ClientOid::from_uuid(client_model.oid),
        )?))
    }

    async fn update_authorization_request_selection(
        &self,
        oid: Uuid,
        session_oid: SessionOid,
        user_oid: Uuid,
        protected_session_id: Option<String>,
        source: SelectionSource,
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        request_interaction::update_authorization_request_selection(
            &self.db,
            oid,
            session_oid,
            user_oid,
            protected_session_id,
            source,
        )
        .await
    }

    async fn mark_authorization_request_completed(
        &self,
        oid: Uuid,
        completed_at: Timestamp,
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        request_interaction::mark_authorization_request_completed(&self.db, oid, completed_at).await
    }

    async fn complete_authorization_request_with_existing_session(
        &self,
        oid: Uuid,
        completed_at: Timestamp,
        user_oid: Uuid,
        client_oid: ClientOid,
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        request_interaction::complete_authorization_request_with_existing_session(
            &self.db,
            oid,
            completed_at,
            user_oid,
            client_oid,
        )
        .await
    }

    async fn record_authorization_request_consent(
        &self,
        oid: Uuid,
        consent_state: ConsentState,
        decided_at: Timestamp,
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        consent::record_authorization_request_consent(&self.db, oid, consent_state, decided_at)
            .await
    }

    async fn has_user_consent(
        &self,
        user_oid: Uuid,
        client_oid: ClientOid,
        requested_scope: &ScopeSet,
        resources: &[String],
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        consent::has_user_consent(&self.db, user_oid, client_oid, requested_scope, resources).await
    }

    async fn user_consented_scope_names(
        &self,
        user_oid: Uuid,
        client_oid: ClientOid,
        resources: &[String],
    ) -> Result<Vec<String>, ClientAuthorizationRepositoryError> {
        consent::user_consented_scope_names(&self.db, user_oid, client_oid, resources).await
    }

    async fn revoke_access_tokens_for_authorization_code(
        &self,
        authorization_code_oid: Uuid,
    ) -> Result<(), ClientAuthorizationRepositoryError> {
        token_revocation::revoke_access_tokens_for_authorization_code(
            &self.db,
            authorization_code_oid,
        )
        .await
    }

    async fn revoke_if_active(
        &self,
        oid: Uuid,
        type_: ClientAuthorizationType,
        now: Timestamp,
    ) -> Result<bool, ClientAuthorizationRepositoryError> {
        token_revocation::revoke_if_active(&self.db, oid, type_, now).await
    }

    async fn rotate_refresh_token(
        &self,
        refresh_oid: Uuid,
        client_oid: ClientOid,
        issued: Vec<PreparedAuthorizationRecord>,
        now: Timestamp,
    ) -> Result<RefreshRotation, ClientAuthorizationRepositoryError> {
        refresh_rotation::rotate_refresh_token(&self.db, refresh_oid, client_oid, issued, now).await
    }

    async fn reject_spent_refresh_token(
        &self,
        refresh_oid: Uuid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<SpentRefreshToken, ClientAuthorizationRepositoryError> {
        refresh_rotation::reject_spent_refresh_token(&self.db, refresh_oid, client_oid, now).await
    }

    async fn revoke_access_token_for_client(
        &self,
        access_oid: Uuid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), ClientAuthorizationRepositoryError> {
        token_revocation::revoke_access_token_for_client(&self.db, access_oid, client_oid, now)
            .await
    }

    async fn revoke_refresh_grant_for_client(
        &self,
        refresh_oid: Uuid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), ClientAuthorizationRepositoryError> {
        token_revocation::revoke_refresh_grant_for_client(&self.db, refresh_oid, client_oid, now)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::backtrace::BacktraceStatus;

    use identity_application::error::ErrorDiagnostics;
    use identity_domain::{
        authentication::SessionOid,
        client_authorization::{
            AccessTokenData, AccessTokenPrincipal, AuthorizationCodeData, ClientAuthorizationData,
        },
    };
    use sea_orm::DbErr;
    use uuid::Uuid;

    use super::{query_failed, subject_user_oid};

    #[test]
    fn query_diagnostics_capture_a_real_stack_before_application_wrapping() {
        let error = query_failed("test.query", DbErr::Custom("bad SQL".into()));
        let diagnostics = ErrorDiagnostics::from_error(&error);
        assert_eq!(diagnostics.operation, Some("test.query"));
        assert_eq!(
            diagnostics.backtrace.unwrap().status(),
            BacktraceStatus::Captured
        );
        assert_eq!(diagnostics.cause, "Custom Error: bad SQL");
    }

    #[test]
    fn machine_tokens_never_select_a_fake_user_subject() {
        let subject = Uuid::new_v4();
        let machine = ClientAuthorizationData::AccessToken(AccessTokenData {
            scope: "management.session.read".to_owned(),
            resources: Vec::new(),
            user_oid: Some(subject.to_string()),
            principal: AccessTokenPrincipal::Client,
            session_oid: None,
            protected_session_id: None,
            authorization_code_oid: None,
            refresh_token_oid: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
            claims: None,
        });
        assert_eq!(subject_user_oid(&machine).unwrap(), None);

        let human = ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
            scope: "openid".to_owned(),
            resources: Vec::new(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            user_oid: subject.to_string(),
            session_oid: SessionOid::generate(),
            protected_session_id: None,
            acr: None,
            amr: Vec::new(),
            acr_values: Vec::new(),
            redirect_uri: "https://example.test/cb".to_owned(),
            redirect_uri_was_supplied: true,
            auth_time: None,
            claims: None,
        });
        assert_eq!(subject_user_oid(&human).unwrap(), Some(subject));
    }
}
