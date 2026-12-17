use crate::error::codes::authorize;

use super::*;

#[derive(Debug, Clone)]
pub struct ThirdPartyInitiatedLoginRequest {
    pub client_id: String,
    pub login_hint: Option<String>,
    pub target_link_uri: Option<Url>,
}

impl AuthorizeService {
    pub async fn third_party_initiated_login(
        &self,
        request: ThirdPartyInitiatedLoginRequest,
    ) -> Result<Url, AppError> {
        let client_id =
            identity_domain::protocol::identifier::parse_client_id(request.client_id.trim())
                .map_err(authorize::error::ClientIdInvalid::map_source())?;

        let client = self
            .client_repo
            .find_by_oid(identity_domain::client::ClientOid::from_uuid(client_id))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        self.initiate_login_uri(
            &client,
            request.login_hint.as_deref(),
            request.target_link_uri.as_ref(),
        )?
        .ok_or_else(|| authorize::error::InitiateLoginUriNotRegistered.into_error())
    }

    /// Where a person whose authorization request is gone can start over: the
    /// client's own login entry, else its home page. `None` when the client
    /// registered neither.
    pub fn sign_in_again_uri(&self, client: &OpenIdConnectClient) -> Result<Option<Url>, AppError> {
        if let Some(uri) = self.initiate_login_uri(client, None, None)? {
            return Ok(Some(uri));
        }
        if let Some(uri) = &client.metadata().client_uri {
            return Ok(Some(uri.clone()));
        }
        Ok(self
            .provider_service
            .built_in_application_uri(client.client().oid))
    }

    fn initiate_login_uri(
        &self,
        client: &OpenIdConnectClient,
        login_hint: Option<&str>,
        target_link_uri: Option<&Url>,
    ) -> Result<Option<Url>, AppError> {
        let Some(mut uri) = client.metadata().initiate_login_uri.clone() else {
            return Ok(None);
        };
        let issuer = self.provider_service.issuer()?;
        {
            let mut query = uri.query_pairs_mut();
            query.append_pair("iss", issuer.as_str());
            query.append_pair(
                "client_id",
                &identity_domain::protocol::identifier::client_id(client.client().oid.as_uuid()),
            );
            if let Some(login_hint) = login_hint {
                query.append_pair("login_hint", login_hint);
            }
            if let Some(target_link_uri) = target_link_uri {
                query.append_pair("target_link_uri", target_link_uri.as_str());
            }
        }
        Ok(Some(uri))
    }
}
