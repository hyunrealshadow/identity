//! PostgreSQL implementations for `GrantArtifactRepository` and `UserConsentRepository`.

use std::error::Error;

use async_trait::async_trait;
use identity_application::error::ErrorContext;
use identity_domain::{
    authentication::{LoginOid, SessionOid},
    client::ClientOid,
    oauth_grant::{
        AccessTokenPrincipal, ClientAuthorization, ClientAuthorizationData, ClientAuthorizationOid,
        ClientAuthorizationType, ConsentState, DeviceAuthorizationApproval,
        DeviceAuthorizationRequestData, DeviceConsumeOutcome, DevicePollOutcome,
        GrantArtifactRepository, GrantArtifactRepositoryError, PreparedAuthorizationRecord,
        PushedAuthorizationRequestData, RefreshRotation, SelectionSource, SpentRefreshToken,
        UserConsentRepository, UserConsentRepositoryError,
    },
    protocol::ScopeSet,
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, DatabaseConnection, EntityTrait,
    FromQueryResult, QueryFilter, TransactionTrait,
};

use crate::database::entity::{
    client::Entity as ClientEntity,
    client_authorization::{
        Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        Model as ClientAuthorizationModel,
    },
};

mod codec;
mod consent;
mod device;
mod issuance;
mod query;
mod refresh_rotation;
mod request_interaction;
mod token_revocation;
pub(in crate::database) mod withdrawal;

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

fn query_failed(
    operation: &'static str,
    error: impl Error + Send + Sync + 'static,
) -> GrantArtifactRepositoryError {
    GrantArtifactRepositoryError::QueryFailed(Box::new(ErrorContext::new(operation, error)))
}

fn query_error<E: Error + Send + Sync + 'static>(
    operation: &'static str,
) -> impl FnOnce(E) -> GrantArtifactRepositoryError {
    move |error| query_failed(operation, error)
}

/// Extract the human subject that must be checked for live state. Machine
/// access tokens have an explicit client principal and carry no user OID; this
/// function never invents one.
fn subject_user_oid(data: &ClientAuthorizationData) -> Option<UserOid> {
    match data {
        ClientAuthorizationData::AuthorizationCode(data) => Some(data.user_oid),
        ClientAuthorizationData::AccessToken(data) => {
            if data.principal == AccessTokenPrincipal::Client {
                None
            } else {
                data.user_oid
            }
        }
        ClientAuthorizationData::RefreshToken(data) => Some(data.user_oid),
        ClientAuthorizationData::DeviceAuthorization(data) => Some(data.user_oid),
        _ => None,
    }
}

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

/// Marks one batch of expired authorizations without deleting their records.
/// The caller repeats until fewer than the batch limit were updated.
pub(crate) async fn expire_due_authorizations_batch(
    db: &DatabaseConnection,
) -> Result<u64, ErrorContext> {
    Ok(db
        .execute(&query::expiration_batch())
        .await
        .map_err(|error| ErrorContext::new("oauth_grant.expire_due_authorizations_batch", error))?
        .rows_affected())
}

pub struct PgGrantArtifactRepository {
    db: DatabaseConnection,
}

impl PgGrantArtifactRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl GrantArtifactRepository for PgGrantArtifactRepository {
    async fn consume_pushed_authorization_request(
        &self,
        digest: &str,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<Option<PushedAuthorizationRequestData>, GrantArtifactRepositoryError> {
        let row = ClientAuthorizationModel::find_by_statement(
            DatabaseBackend::Postgres.build(&query::consume_par(digest, client_oid.as_uuid(), now)),
        )
        .one(&self.db)
        .await
        .map_err(query_error(
            "oauth_grant.consume_pushed_authorization_request",
        ))?;
        row.map(|row| codec::parse_pushed_authorization_request(row.data))
            .transpose()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "create"))]
    async fn create(
        &self,
        client_oid: ClientOid,
        data: ClientAuthorizationData,
        expires_at: Timestamp,
    ) -> Result<ClientAuthorization, GrantArtifactRepositoryError> {
        let transaction = self
            .db
            .begin()
            .await
            .map_err(query_error("oauth_grant.create"))?;
        let record = PreparedAuthorizationRecord {
            oid: ClientAuthorizationOid::generate(),
            data,
            expires_at,
        };
        issuance::lock_subject(
            &transaction,
            &record.data,
            &target_resource_uris(&record.data),
        )
        .await?
        .map_err(query_error("oauth_grant.create"))?;
        let model = issuance::insert(&transaction, client_oid, record).await?;
        transaction
            .commit()
            .await
            .map_err(query_error("oauth_grant.create"))?;
        codec::to_domain(model, client_oid)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    async fn find_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
        let Some((request_model, Some(client_model))) = ClientAuthorizationEntity::find()
            .filter(ClientAuthorizationColumn::Oid.eq(oid.as_uuid()))
            .inner_join(ClientEntity)
            .select_also(ClientEntity)
            .one(&self.db)
            .await
            .map_err(query_error("oauth_grant.find_by_oid"))?
        else {
            return Ok(None);
        };

        Ok(Some(codec::to_domain(
            request_model,
            ClientOid::from_uuid(client_model.oid),
        )?))
    }

    async fn update_authorization_request_selection(
        &self,
        oid: ClientAuthorizationOid,
        session_oid: SessionOid,
        user_oid: UserOid,
        protected_session_id: Option<String>,
        source: SelectionSource,
    ) -> Result<bool, GrantArtifactRepositoryError> {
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
        oid: ClientAuthorizationOid,
        completed_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        request_interaction::mark_authorization_request_completed(&self.db, oid, completed_at).await
    }

    async fn complete_authorization_request_with_existing_session(
        &self,
        oid: ClientAuthorizationOid,
        completed_at: Timestamp,
        user_oid: UserOid,
        client_oid: ClientOid,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        request_interaction::complete_authorization_request_with_existing_session(
            &self.db,
            oid,
            completed_at,
            user_oid,
            client_oid,
        )
        .await
    }

    async fn revoke_access_tokens_for_authorization_code(
        &self,
        authorization_code_oid: ClientAuthorizationOid,
    ) -> Result<(), GrantArtifactRepositoryError> {
        token_revocation::revoke_access_tokens_for_authorization_code(
            &self.db,
            authorization_code_oid,
        )
        .await
    }

    async fn revoke_if_active(
        &self,
        oid: ClientAuthorizationOid,
        type_: ClientAuthorizationType,
        now: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        token_revocation::revoke_if_active(&self.db, oid, type_, now).await
    }

    async fn rotate_refresh_token(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        issued: Vec<PreparedAuthorizationRecord>,
        now: Timestamp,
    ) -> Result<RefreshRotation, GrantArtifactRepositoryError> {
        refresh_rotation::rotate_refresh_token(&self.db, refresh_oid, client_oid, issued, now).await
    }

    async fn reject_spent_refresh_token(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<SpentRefreshToken, GrantArtifactRepositoryError> {
        refresh_rotation::reject_spent_refresh_token(&self.db, refresh_oid, client_oid, now).await
    }

    async fn revoke_access_token_for_client(
        &self,
        access_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), GrantArtifactRepositoryError> {
        token_revocation::revoke_access_token_for_client(&self.db, access_oid, client_oid, now)
            .await
    }

    async fn revoke_refresh_grant_for_client(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), GrantArtifactRepositoryError> {
        token_revocation::revoke_refresh_grant_for_client(&self.db, refresh_oid, client_oid, now)
            .await
    }

    async fn create_device_request(
        &self,
        client_oid: ClientOid,
        data: DeviceAuthorizationRequestData,
        expires_at: Timestamp,
    ) -> Result<ClientAuthorization, GrantArtifactRepositoryError> {
        device::create_device_request(&self.db, client_oid, data, expires_at).await
    }

    async fn find_device_request_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
        device::find_device_request_by_oid(&self.db, oid).await
    }

    async fn find_device_request_by_device_code_digest(
        &self,
        digest: &str,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
        device::find_device_request_by_device_code_digest(&self.db, digest).await
    }

    async fn find_active_device_request_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
        device::find_active_device_request_by_user_code(&self.db, user_code).await
    }

    async fn find_device_authorization_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError> {
        device::find_device_authorization_by_oid(&self.db, oid).await
    }

    async fn claim_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        login_oid: LoginOid,
        session_oid: SessionOid,
        now: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        device::request_state::claim_device_request(
            &self.db,
            request_oid,
            login_oid,
            session_oid,
            now,
        )
        .await
    }

    async fn record_device_poll(
        &self,
        request_oid: ClientAuthorizationOid,
        polled_at: Timestamp,
    ) -> Result<DevicePollOutcome, GrantArtifactRepositoryError> {
        device::request_state::record_device_poll(&self.db, request_oid, polled_at).await
    }

    async fn approve_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        approval: DeviceAuthorizationApproval,
        decided_at: Timestamp,
    ) -> Result<Option<ClientAuthorizationOid>, GrantArtifactRepositoryError> {
        device::request_state::approve_device_request(&self.db, request_oid, approval, decided_at)
            .await
    }

    async fn deny_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        user_oid: UserOid,
        decided_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        device::request_state::deny_device_request(&self.db, request_oid, user_oid, decided_at)
            .await
    }

    async fn consume_device_request_with_tokens(
        &self,
        request_oid: ClientAuthorizationOid,
        records: Vec<PreparedAuthorizationRecord>,
        now: Timestamp,
    ) -> Result<DeviceConsumeOutcome, GrantArtifactRepositoryError> {
        device::redemption::consume_device_request_with_tokens(&self.db, request_oid, records, now)
            .await
    }

    async fn revoke_device_authorization(
        &self,
        device_authorization_oid: ClientAuthorizationOid,
        revoked_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError> {
        device::revoke_device_authorization(&self.db, device_authorization_oid, revoked_at).await
    }

    async fn revoke_device_authorizations_for_user(
        &self,
        user_oid: UserOid,
        revoked_at: Timestamp,
    ) -> Result<u64, GrantArtifactRepositoryError> {
        device::revoke_device_authorizations_for_user(&self.db, user_oid, revoked_at).await
    }
}

pub struct PgUserConsentRepository {
    db: DatabaseConnection,
}

impl PgUserConsentRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl UserConsentRepository for PgUserConsentRepository {
    async fn record_authorization_request_consent(
        &self,
        oid: ClientAuthorizationOid,
        consent_state: ConsentState,
        decided_at: Timestamp,
    ) -> Result<bool, UserConsentRepositoryError> {
        consent::record_authorization_request_consent(&self.db, oid, consent_state, decided_at)
            .await
    }

    async fn user_consented_scope_names(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        resources: &[String],
    ) -> Result<Vec<String>, UserConsentRepositoryError> {
        consent::user_consented_scope_names(&self.db, user_oid, client_oid, resources).await
    }

    async fn has_user_consent(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        requested_scope: &ScopeSet,
        resources: &[String],
    ) -> Result<bool, UserConsentRepositoryError> {
        consent::has_user_consent(&self.db, user_oid, client_oid, requested_scope, resources).await
    }
}

#[cfg(test)]
mod tests {
    use std::backtrace::BacktraceStatus;

    use identity_application::error::ErrorDiagnostics;
    use identity_domain::{
        authentication::SessionOid,
        oauth_grant::{
            AccessTokenData, AccessTokenPrincipal, AuthorizationCodeData, ClientAuthorizationData,
        },
        user::UserOid,
    };
    use sea_orm::DbErr;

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
        let subject = UserOid::generate();
        let machine = ClientAuthorizationData::AccessToken(AccessTokenData {
            scope: "management.session.read".to_owned(),
            resources: Vec::new(),
            user_oid: Some(subject),
            principal: AccessTokenPrincipal::Client,
            session_oid: None,
            protected_session_id: None,
            authorization_code_oid: None,
            refresh_token_oid: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
            claims: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        });
        assert_eq!(subject_user_oid(&machine), None);

        let human = ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
            scope: "openid".to_owned(),
            resources: Vec::new(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
            user_oid: subject,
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
        assert_eq!(subject_user_oid(&human), Some(subject));
    }
}
