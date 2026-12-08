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
            identity_domain::openid_connect::identifier::parse_client_id(request.client_id.trim())
                .map_err(authorize::error::ClientIdInvalid::map_source())?;

        let client = self
            .client_repo
            .find_by_oid(identity_domain::client::ClientOid::from_uuid(client_id))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        let mut redirect_uri = client
            .metadata()
            .initiate_login_uri
            .clone()
            .ok_or_else(|| authorize::error::InitiateLoginUriNotRegistered.into_error())?;
        let issuer = self.provider_service.issuer()?;

        {
            let mut query = redirect_uri.query_pairs_mut();
            query.append_pair("iss", issuer.as_str());
            query.append_pair(
                "client_id",
                &identity_domain::openid_connect::identifier::client_id(
                    client.client().oid.as_uuid(),
                ),
            );
            if let Some(login_hint) = request.login_hint.as_deref() {
                query.append_pair("login_hint", login_hint);
            }
            if let Some(target_link_uri) = request.target_link_uri.as_ref() {
                query.append_pair("target_link_uri", target_link_uri.as_str());
            }
        }

        Ok(redirect_uri)
    }
}
