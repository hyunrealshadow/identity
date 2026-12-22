use super::AuthorizeService;
use crate::error::{AppError, codes::authorize};
use crate::observability::{BusinessEvent, EventValue};
use identity_domain::{
    client::ClientOid,
    client::OpenIdConnectClient,
    oauth_grant::AuthorizationRequestData,
    oauth_grant::{ClientAuthorizationOid, ConsentState},
    protocol::ScopeSet,
    user::UserOid,
};
use jiff::Timestamp;

impl AuthorizeService {
    pub async fn load_consent_context(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<(AuthorizationRequestData, OpenIdConnectClient), AppError> {
        let request = self
            .load_authorization_request(authorization_request_id)
            .await?;
        let client = self
            .client_repo
            .find_by_oid(request.client_id)
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        Ok((request, client))
    }

    pub async fn record_consent_by_login(
        &self,
        protected_login_oid: &str,
        consent_state: ConsentState,
    ) -> Result<(), AppError> {
        let login = self.load_login_by_protected_id(protected_login_oid).await?;
        self.record_consent_decision(login.client_authorization_oid, consent_state)
            .await
    }

    pub async fn user_consented_scope_names(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        resources: &[String],
    ) -> Result<Vec<String>, AppError> {
        self.user_consent_repo
            .user_consented_scope_names(user_oid, client_oid, resources)
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())
    }

    pub async fn has_user_consent(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        requested_scope: &str,
        resources: &[String],
    ) -> Result<bool, AppError> {
        let requested_scope = ScopeSet::parse_for_resources(requested_scope, resources)
            .map_err(authorize::error::DeserializeRequestFailed::map_source())?;
        self.user_consent_repo
            .has_user_consent(user_oid, client_oid, &requested_scope, resources)
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())
    }

    #[tracing::instrument(skip_all, name = "consent.record")]
    pub async fn record_consent_decision(
        &self,
        authorization_request_id: ClientAuthorizationOid,
        consent_state: ConsentState,
    ) -> Result<(), AppError> {
        let decision = match consent_state {
            ConsentState::Approved => "granted",
            ConsentState::Denied => "denied",
            _ => "recorded",
        };
        let updated = self
            .user_consent_repo
            .record_authorization_request_consent(
                authorization_request_id,
                consent_state,
                Timestamp::now(),
            )
            .await
            .map_err(authorize::error::StoreRequestFailed::map_source())?;

        if !updated {
            return Err(Self::interaction_conflict());
        }

        self.events.emit(
            BusinessEvent::business("consent.decision")
                .outcome(decision)
                .attribute(
                    "authorization_request_id",
                    EventValue::Text(authorization_request_id.as_uuid().to_string()),
                ),
        );

        Ok(())
    }
}
