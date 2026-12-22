use identity_domain::{
    authentication::{AuthenticationContextClass, SessionOid},
    oauth_grant::{
        AccessTokenData, AccessTokenOid, AccessTokenPrincipal, ClientAuthenticationMode,
        ClientAuthorizationData, ClientAuthorizationOid,
    },
    protocol::{API_RESOURCE, TokenEndpointAuthMethod},
};
use jiff::{SignedDuration, Timestamp};
use url::form_urlencoded::Serializer;
use uuid::Uuid;

use super::code_flow::{AuthorizationCodeContext, session_state_for_authorize_response};
use crate::{
    error::codes::{authorize, common},
    openid_connect::signing::{AccessTokenJwtInput, IdTokenJwtInput},
};

use super::*;

fn front_channel_token_mode(client: &OpenIdConnectClient) -> ClientAuthenticationMode {
    if client
        .metadata()
        .allows_token_endpoint_auth_method(TokenEndpointAuthMethod::None)
    {
        ClientAuthenticationMode::Public
    } else {
        ClientAuthenticationMode::Confidential
    }
}

#[derive(Clone, Copy)]
pub(super) struct AuthenticationContext<'a> {
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: &'a [String],
}

impl AuthorizeService {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn approve_implicit_flow(
        &self,
        request: &AuthorizationRequestData,
        session_oid: SessionOid,
        protected_session_id: &str,
        op_browser_state: &str,
        user_oid: Uuid,
        response_type: ResponseType,
        authentication: AuthenticationContext<'_>,
    ) -> Result<Url, AppError> {
        if ScopeSet::parse_for_resources(&request.scope, &request.resources)
            .map(|scope| scope.has_management_scopes())
            .unwrap_or(false)
        {
            return Err(authorize::error::ResponseTypeInvalid::new(response_type).into_error());
        }
        let nonce = request
            .nonce
            .as_deref()
            .ok_or_else(|| authorize::error::ImplicitNonceRequired.into_error())?;

        let redirect_uri = Url::parse(&request.redirect_uri)
            .map_err(authorize::error::StoredRedirectUriInvalid::map_source())?;

        let client_id = request.client_id;

        let client = self
            .client_repo
            .find_by_oid(client_id)
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        if client.metadata().require_auth_time == Some(true) && authentication.auth_time.is_none() {
            return Err(authorize::error::SerializeCodeFailed.into_error());
        }

        let user_oid_obj = UserOid::from_uuid(user_oid);
        let user = self
            .user_repo
            .find_by_oid(user_oid_obj)
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ImplicitUserNotFound.into_error())?;
        if !user.enabled || user.is_effectively_locked(Timestamp::now()) {
            return Err(authorize::error::ImplicitUserNotFound.into_error());
        }

        let issuer = self.provider_service.issuer()?;
        let (signing_key_id, signing_key_pem, signing_alg) =
            self.load_access_token_signing_key_impl(&client).await?;
        let audience = identity_domain::protocol::identifier::client_id(client_id);
        let auth_time_val = authentication
            .auth_time
            .unwrap_or_else(|| Timestamp::now().as_second());
        let scope = ScopeSet::parse_for_resources(&request.scope, &request.resources)
            .map_err(authorize::error::ScopeInvalid::map_source())?;
        let access_token_audience = if scope.has_api_scopes() {
            API_RESOURCE
        } else {
            audience.as_str()
        };
        let claims = request.claims.clone();

        let access_token = if response_type.includes_access_token() {
            let (token_oid, resources) = self
                .create_front_channel_access_token_record(
                    client_id,
                    &request.resources,
                    AccessTokenData {
                        scope: request.scope.clone(),
                        resources: Vec::new(),
                        user_oid: Some(user_oid_obj),
                        principal: AccessTokenPrincipal::User,
                        session_oid: Some(session_oid),
                        protected_session_id: Some(protected_session_id.to_owned()),
                        authorization_code_oid: None,
                        refresh_token_oid: None,
                        device_authorization_oid: None,
                        client_authentication_mode: Some(front_channel_token_mode(&client)),
                        claims: claims.clone(),
                        auth_time: Some(auth_time_val),
                        acr: authentication.acr,
                        amr: authentication.amr.to_vec(),
                    },
                )
                .await?;
            let subject = identity_domain::protocol::identifier::user_subject(user_oid);
            Some(
                self.issue_access_token(AccessTokenJwtInput {
                    resources: &resources,
                    token_oid,
                    key_id: &signing_key_id,
                    private_key_pem: &signing_key_pem,
                    alg: signing_alg,
                    issuer: &issuer,
                    audience: access_token_audience,
                    client_id: &audience,
                    subject: &subject,
                    principal: AccessTokenPrincipal::User,
                    client: &client,
                    user: Some(&user),
                    protected_session_id: Some(protected_session_id),
                    scope: &request.scope,
                    auth_time: Some(auth_time_val),
                    acr: authentication.acr,
                    amr: authentication.amr,
                })
                .await?,
            )
        } else {
            None
        };

        let expires_in = if access_token.is_some() {
            self.provider_service.access_token_ttl_seconds()
        } else {
            0
        };

        let (id_key_id, id_key_pem, id_token_alg) = self
            .load_id_token_signing_key_impl(
                client.metadata().id_token_signed_response_algs.as_deref(),
            )
            .await?;
        let signed_id_token = self
            .sign_id_token(IdTokenJwtInput {
                key_id: &id_key_id,
                private_key_pem: &id_key_pem,
                alg: id_token_alg,
                issuer: &issuer,
                audience: &audience,
                client: &client,
                user: &user,
                nonce: Some(nonce),
                auth_time: Some(auth_time_val),
                acr: authentication.acr,
                amr: authentication.amr,
                access_token: access_token.as_deref(),
                code: None,
                protected_session_id: Some(protected_session_id),
                standard_claims_scope: access_token.is_none().then_some(&scope),
                claims_request: claims.as_ref(),
            })
            .await?;

        let id_token = self
            .encrypt_id_token_for_client(&signed_id_token, &client)
            .await?;

        let mut fragment = Serializer::new(String::new());
        fragment.append_pair("id_token", &id_token);
        if let Some(ref at) = access_token {
            fragment.append_pair("access_token", at);
            fragment.append_pair("token_type", "Bearer");
            fragment.append_pair("expires_in", &expires_in.to_string());
            fragment.append_pair("scope", &request.scope);
        }
        fragment.append_pair("state", &request.state);
        fragment.append_pair("iss", issuer.as_str());
        fragment.append_pair(
            "session_state",
            &session_state_for_authorize_response(request, op_browser_state)?,
        );

        let mut url = redirect_uri;
        url.set_fragment(Some(&fragment.finish()));

        Ok(url)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn approve_hybrid_flow(
        &self,
        request: &AuthorizationRequestData,
        authorization_request_id: ClientAuthorizationOid,
        session_oid: SessionOid,
        protected_session_id: &str,
        op_browser_state: &str,
        user_oid: Uuid,
        response_type: ResponseType,
        authentication: AuthenticationContext<'_>,
    ) -> Result<Url, AppError> {
        let redirect_uri = Url::parse(&request.redirect_uri)
            .map_err(authorize::error::StoredRedirectUriInvalid::map_source())?;
        let client_id = request.client_id;
        let client = self
            .client_repo
            .find_by_oid(client_id)
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        if response_type.includes_id_token()
            && client.metadata().require_auth_time == Some(true)
            && authentication.auth_time.is_none()
        {
            return Err(authorize::error::SerializeCodeFailed.into_error());
        }
        let (code, authorization_code_oid) = self
            .create_authorization_code(
                request,
                AuthorizationCodeContext {
                    authorization_request_id,
                    user_oid,
                    session_oid,
                    protected_session_id,
                    op_browser_state,
                    authentication,
                },
            )
            .await?;

        let issuer = self.provider_service.issuer()?;
        let (signing_key_id, signing_key_pem, signing_alg) =
            self.load_access_token_signing_key_impl(&client).await?;
        let audience = identity_domain::protocol::identifier::client_id(client_id);
        let scope = ScopeSet::parse_for_resources(&request.scope, &request.resources)
            .map_err(authorize::error::ScopeInvalid::map_source())?;
        let access_token_audience = if scope.has_api_scopes() {
            API_RESOURCE
        } else {
            audience.as_str()
        };
        let claims = request.claims.clone();

        let user = self
            .user_repo
            .find_by_oid(UserOid::from_uuid(user_oid))
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ImplicitUserNotFound.into_error())?;
        if !user.enabled || user.is_effectively_locked(Timestamp::now()) {
            return Err(authorize::error::ImplicitUserNotFound.into_error());
        }

        let access_token = if response_type.includes_access_token() {
            let auth_time_val = authentication
                .auth_time
                .unwrap_or_else(|| Timestamp::now().as_second());
            let (token_oid, resources) = self
                .create_front_channel_access_token_record(
                    client_id,
                    &request.resources,
                    AccessTokenData {
                        scope: request.scope.clone(),
                        resources: Vec::new(),
                        user_oid: Some(UserOid::from_uuid(user_oid)),
                        principal: AccessTokenPrincipal::User,
                        session_oid: Some(session_oid),
                        protected_session_id: Some(protected_session_id.to_owned()),
                        authorization_code_oid: Some(authorization_code_oid),
                        refresh_token_oid: None,
                        device_authorization_oid: None,
                        client_authentication_mode: Some(front_channel_token_mode(&client)),
                        claims: claims.clone(),
                        auth_time: Some(auth_time_val),
                        acr: authentication.acr,
                        amr: authentication.amr.to_vec(),
                    },
                )
                .await?;
            let subject = identity_domain::protocol::identifier::user_subject(user_oid);
            Some(
                self.issue_access_token(AccessTokenJwtInput {
                    resources: &resources,
                    token_oid,
                    key_id: &signing_key_id,
                    private_key_pem: &signing_key_pem,
                    alg: signing_alg,
                    issuer: &issuer,
                    audience: access_token_audience,
                    client_id: &audience,
                    subject: &subject,
                    principal: AccessTokenPrincipal::User,
                    client: &client,
                    user: Some(&user),
                    protected_session_id: Some(protected_session_id),
                    scope: &request.scope,
                    auth_time: Some(auth_time_val),
                    acr: authentication.acr,
                    amr: authentication.amr,
                })
                .await?,
            )
        } else {
            None
        };

        let id_token = if response_type.includes_id_token() {
            let (id_key_id, id_key_pem, id_token_alg) = self
                .load_id_token_signing_key_impl(
                    client.metadata().id_token_signed_response_algs.as_deref(),
                )
                .await?;
            let nonce = request
                .nonce
                .as_deref()
                .ok_or_else(|| authorize::error::ImplicitNonceRequired.into_error())?;
            let signed_id_token = self
                .sign_id_token(IdTokenJwtInput {
                    key_id: &id_key_id,
                    private_key_pem: &id_key_pem,
                    alg: id_token_alg,
                    issuer: &issuer,
                    audience: &audience,
                    client: &client,
                    user: &user,
                    nonce: Some(nonce),
                    auth_time: Some(
                        authentication
                            .auth_time
                            .unwrap_or_else(|| Timestamp::now().as_second()),
                    ),
                    acr: authentication.acr,
                    amr: authentication.amr,
                    access_token: access_token.as_deref(),
                    code: Some(&code),
                    protected_session_id: Some(protected_session_id),
                    standard_claims_scope: None,
                    claims_request: claims.as_ref(),
                })
                .await?;
            Some(
                self.encrypt_id_token_for_client(&signed_id_token, &client)
                    .await?,
            )
        } else {
            None
        };

        let mut fragment = Serializer::new(String::new());
        fragment.append_pair("code", &code);
        if let Some(ref id_token) = id_token {
            fragment.append_pair("id_token", id_token);
        }
        if let Some(ref access_token) = access_token {
            fragment.append_pair("access_token", access_token);
            fragment.append_pair("token_type", "Bearer");
            let expires_in = self
                .provider_service
                .openid_connect_settings()
                .tokens
                .access_token_lifetime_seconds
                .max(1)
                .to_string();
            fragment.append_pair("expires_in", &expires_in);
            fragment.append_pair("scope", &request.scope);
        }
        fragment.append_pair("state", &request.state);
        fragment.append_pair("iss", issuer.as_str());
        fragment.append_pair(
            "session_state",
            &session_state_for_authorize_response(request, op_browser_state)?,
        );

        let mut url = redirect_uri;
        url.set_fragment(Some(&fragment.finish()));
        Ok(url)
    }

    async fn create_front_channel_access_token_record(
        &self,
        client_id: ClientOid,
        resources: &[String],
        mut data: AccessTokenData,
    ) -> Result<(AccessTokenOid, Vec<String>), AppError> {
        let selection = self
            .provider_service
            .select_resources(resources, resources, &data.scope)
            .await?;
        if selection.scope != data.scope {
            return Err(common::error::InvalidTarget.into_error());
        }
        // Persist exactly the selection used for the front-channel JWT
        // audience/scope; an empty selection stays empty rather than inventing
        // a resource from the client-ID audience.
        data.resources = selection.resources.clone();
        let record = self
            .grant_artifact_repo
            .create(
                client_id,
                ClientAuthorizationData::AccessToken(data),
                Timestamp::now()
                    + SignedDuration::from_secs(
                        self.provider_service
                            .openid_connect_settings()
                            .tokens
                            .access_token_lifetime_seconds,
                    ),
            )
            .await
            .map_err(authorize::error::StoreCodeFailed::map_source())?;
        Ok((
            AccessTokenOid::from_uuid(record.oid.as_uuid()),
            selection.resources,
        ))
    }
}
