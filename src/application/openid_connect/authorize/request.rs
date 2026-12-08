use super::AuthorizeService;
use crate::error::{AppError, codes::authorize};
use crate::observability::{BusinessEvent, EventValue};
use identity_domain::{
    client_authorization::{
        ClientAuthorization, ClientAuthorizationData, ClientAuthorizationType,
        StoredAuthorizationRequest,
    },
    openid_connect::{AuthorizationRequest, AuthorizationRequestData},
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

impl AuthorizeService {
    pub(super) async fn load_authorization_request_record(
        &self,
        authorization_request_id: Uuid,
    ) -> Result<ClientAuthorization, AppError> {
        let record = self
            .client_authorization_repo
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

    #[tracing::instrument(skip_all, name = "authorization.request.create")]
    pub async fn create_authorization_request(
        &self,
        request: &AuthorizationRequest,
    ) -> Result<Uuid, AppError> {
        let data = ClientAuthorizationData::AuthorizationRequest(StoredAuthorizationRequest {
            request: AuthorizationRequestData::from(request),
            interaction: Default::default(),
        });

        let record = self
            .client_authorization_repo
            .create(
                identity_domain::client::ClientOid::from_uuid(request.client_id),
                data,
                Timestamp::now() + SignedDuration::from_mins(10),
            )
            .await
            .map_err(authorize::error::StoreRequestFailed::map_source())?;
        self.events.emit(
            BusinessEvent::business("authorization.request.created")
                .outcome("success")
                .attribute(
                    "authorization_request_id",
                    EventValue::Text(record.oid.to_string()),
                )
                .attribute(
                    "client_oid",
                    EventValue::Text(request.client_id.to_string()),
                ),
        );

        Ok(record.oid)
    }

    pub async fn load_authorization_request(
        &self,
        authorization_request_id: Uuid,
    ) -> Result<AuthorizationRequestData, AppError> {
        Ok(self
            .load_stored_authorization_request(authorization_request_id)
            .await?
            .request)
    }

    pub async fn load_stored_authorization_request(
        &self,
        authorization_request_id: Uuid,
    ) -> Result<StoredAuthorizationRequest, AppError> {
        let record = self
            .load_authorization_request_record(authorization_request_id)
            .await?;

        Self::stored_authorization_request(record.data)
    }
}
