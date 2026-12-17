use super::AuthorizeService;
use crate::error::{AppError, codes::authorize};
use crate::observability::{BusinessEvent, EventValue};
use identity_domain::{
    oauth_grant::{AuthorizationRequest, AuthorizationRequestData},
    oauth_grant::{
        ClientAuthorization, ClientAuthorizationData, ClientAuthorizationOid,
        ClientAuthorizationType, StoredAuthorizationRequest,
    },
};
use jiff::{SignedDuration, Timestamp};

impl AuthorizeService {
    pub(super) async fn load_authorization_request_record(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<ClientAuthorization, AppError> {
        let record = self
            .grant_artifact_repo
            .find_by_oid(authorization_request_id)
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())?
            .ok_or_else(|| authorize::error::AuthzRequestNotFound.into_error())?;

        if record.type_ != ClientAuthorizationType::AuthorizationRequest {
            return Err(authorize::error::AuthzRequestTypeMismatch.into_error());
        }

        Ok(record)
    }

    pub(super) fn stored_authorization_request(
        data: ClientAuthorizationData,
    ) -> Result<StoredAuthorizationRequest, AppError> {
        match data {
            ClientAuthorizationData::AuthorizationRequest(stored) => Ok(stored),
            _ => Err(authorize::error::DeserializeRequestFailed.into_error()),
        }
    }

    /// The request outlives the sign-in it waits for, so a sign-in that ran
    /// out of time can be restarted for the same request.
    fn authorization_request_lifetime(&self) -> SignedDuration {
        const MINIMUM: SignedDuration = SignedDuration::from_mins(10);
        const RESTART_WINDOW: SignedDuration = SignedDuration::from_mins(5);
        SignedDuration::try_from(self.provider_service.session_settings().login_lifetime())
            .map_or(MINIMUM, |login| {
                login.saturating_add(RESTART_WINDOW).max(MINIMUM)
            })
    }

    #[tracing::instrument(skip_all, name = "authorization.request.create")]
    pub async fn create_authorization_request(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<ClientAuthorizationOid, AppError> {
        let data = ClientAuthorizationData::AuthorizationRequest(StoredAuthorizationRequest {
            request: AuthorizationRequestData::from(request),
            interaction: Default::default(),
        });

        let record = self
            .grant_artifact_repo
            .create(
                request.client_id,
                data,
                Timestamp::now() + self.authorization_request_lifetime(),
            )
            .await
            .map_err(authorize::error::StoreRequestFailed::map_source())?;
        self.events.emit(
            BusinessEvent::business("authorization.request.created")
                .outcome("success")
                .attribute(
                    "authorization_request_id",
                    EventValue::Text(record.oid.as_uuid().to_string()),
                )
                .attribute(
                    "client_oid",
                    EventValue::Text(request.client_id.as_uuid().to_string()),
                ),
        );

        Ok(record.oid)
    }

    pub async fn load_authorization_request(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<AuthorizationRequestData, AppError> {
        Ok(self
            .load_stored_authorization_request(authorization_request_id)
            .await?
            .request)
    }

    pub async fn load_stored_authorization_request(
        &self,
        authorization_request_id: ClientAuthorizationOid,
    ) -> Result<StoredAuthorizationRequest, AppError> {
        let record = self
            .load_authorization_request_record(authorization_request_id)
            .await?;

        Self::stored_authorization_request(record.data)
    }
}
