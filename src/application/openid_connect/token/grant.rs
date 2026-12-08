//! Steps shared by the user grants: client authentication, the live user and
//! the ID token.

use identity_domain::{
    authentication::AuthenticationContextClass,
    client_authorization::ClientAuthenticationMode,
    openid_connect::{ClientAssertionType, TokenEndpointAuthMethod},
};
use jiff::Timestamp;
use url::Url;

use super::{
    exchange::resolve_client_id,
    signing::{id_token_standard_claims_scope, validate_id_token_auth_time},
    *,
};
use crate::{
    error::codes::token,
    observability::{BusinessEvent, EventValue},
    openid_connect::signing::IdTokenJwtInput,
};

/// Client credentials as presented at the token endpoint.
pub(super) struct PresentedClient<'a> {
    pub client_id: Option<String>,
    pub secret: Option<&'a str>,
    pub secret_basic: bool,
    pub assertion_type: Option<ClientAssertionType>,
    pub assertion: Option<&'a str>,
}

/// The authenticated client of a grant request.
pub(super) struct GrantClient {
    /// The identifier the client presented.
    pub client_id: String,
    pub oid: Uuid,
    pub client: OpenIdConnectClient,
    pub mode: ClientAuthenticationMode,
}

impl GrantClient {
    /// The mode a stored grant was issued under. A grant from before modes
    /// were recorded follows the client's registration.
    pub(super) fn issued_mode(
        &self,
        stored: Option<ClientAuthenticationMode>,
    ) -> ClientAuthenticationMode {
        stored.unwrap_or_else(|| {
            if self
                .client
                .metadata()
                .effective_token_endpoint_auth_methods()
                == [TokenEndpointAuthMethod::None]
            {
                ClientAuthenticationMode::Public
            } else {
                ClientAuthenticationMode::Confidential
            }
        })
    }
}

/// What an ID token issued next to an access token states.
pub(super) struct GrantIdToken<'a> {
    pub signing_key: &'a (String, String, JwsAlgorithm),
    pub issuer: &'a Url,
    pub audience: &'a str,
    pub client: &'a OpenIdConnectClient,
    pub user: &'a User,
    pub usable_scope: &'a ScopeSet,
    pub nonce: Option<&'a str>,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: &'a [String],
    pub access_token: &'a str,
    pub protected_session_id: Option<&'a str>,
}

impl TokenService {
    pub(super) async fn authenticate_grant_client(
        &self,
        presented: PresentedClient<'_>,
        event: &mut BusinessEvent,
    ) -> Result<GrantClient, AppError> {
        let mode = ClientAuthenticationMode::from_credentials(
            presented.secret.is_some() || presented.assertion.is_some(),
        );
        let client_id = resolve_client_id(
            presented.client_id,
            presented.assertion_type,
            presented.assertion,
        )?;
        let oid = self
            .client_authentication
            .authenticate_client(
                &client_id,
                presented.secret,
                presented.secret_basic,
                presented.assertion_type,
                presented.assertion,
            )
            .await?;
        event
            .attributes
            .push(("client_oid", EventValue::Text(oid.to_string())));
        let client = self
            .client_repo
            .find_by_oid(ClientOid::from_uuid(oid))
            .await
            .map_err(token::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| token::error::ClientNotFound.into_error())?;
        Ok(GrantClient {
            client_id,
            oid,
            client,
            mode,
        })
    }

    /// The enabled, unlocked user behind a grant, or `unavailable`.
    pub(super) async fn grant_user(
        &self,
        user_oid: Uuid,
        now: Timestamp,
        unavailable: impl Fn() -> AppError,
    ) -> Result<User, AppError> {
        let user = self
            .user_repo
            .find_by_oid(UserOid::from_uuid(user_oid))
            .await
            .map_err(token::error::UserLookupFailed::map_source())?
            .ok_or_else(&unavailable)?;
        if !user.enabled || user.is_effectively_locked(now) {
            return Err(unavailable());
        }
        Ok(user)
    }

    /// The key ID tokens of `client` are signed with. An ID token is refused
    /// before anything is issued when its `auth_time` requirement is unmet.
    pub(super) async fn prepare_id_token_key(
        &self,
        client: &OpenIdConnectClient,
        usable_scope: &ScopeSet,
        auth_time: Option<i64>,
    ) -> Result<(String, String, JwsAlgorithm), AppError> {
        if usable_scope.contains_openid() {
            validate_id_token_auth_time(client, auth_time)?;
        }
        self.load_configured_signing_key(client.metadata().id_token_signed_response_algs.as_deref())
            .await
    }

    /// A signed, and where registered encrypted, ID token when the usable
    /// scope contains `openid`.
    pub(super) async fn issue_id_token(
        &self,
        input: GrantIdToken<'_>,
    ) -> Result<Option<String>, AppError> {
        if !input.usable_scope.contains_openid() {
            return Ok(None);
        }
        let (key_id, private_key_pem, alg) = input.signing_key;
        let standard_claims_scope =
            id_token_standard_claims_scope(input.client, &input.usable_scope.to_scope_string())?;
        let signed = self
            .sign_id_token(IdTokenJwtInput {
                key_id,
                private_key_pem,
                alg: *alg,
                issuer: input.issuer,
                audience: input.audience,
                client: input.client,
                user: input.user,
                nonce: input.nonce,
                auth_time: input.auth_time,
                acr: input.acr,
                amr: input.amr,
                access_token: Some(input.access_token),
                code: None,
                protected_session_id: input.protected_session_id,
                standard_claims_scope: standard_claims_scope.as_ref(),
                claims_request: None,
            })
            .await?;
        self.encrypt_token_for_client(&signed, input.client)
            .await
            .map(Some)
    }
}
