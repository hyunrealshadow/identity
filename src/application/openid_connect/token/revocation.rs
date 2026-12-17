use jiff::Timestamp;
use josekit::jwt;
use uuid::Uuid;

use super::{TokenRevocationParams, TokenService, resolve_client_id};
use crate::{
    application::error::{AppError, codes::token},
    domain::{
        client::OpenIdConnectClientMetadata,
        key::DataProtectionError,
        oauth_grant::{
            ClientAuthenticationMode, ClientAuthorizationData, ClientAuthorizationOid,
            ClientAuthorizationType,
        },
        protocol::{TokenEndpointAuthMethod, claim::JwtClaimNames},
    },
    openid_connect::token_validation::opaque_access_token_oid,
};

impl TokenService {
    /// RFC 7009: an unknown token is a successful no-op after client authentication.
    #[tracing::instrument(skip_all, name = "token.revoke")]
    pub async fn revoke_token(&self, params: TokenRevocationParams) -> Result<(), AppError> {
        let client_id = resolve_client_id(
            params.client_id,
            params.client_assertion_type,
            params.client_assertion.as_deref(),
        )?;
        if params.client_secret.is_none() && params.client_assertion.is_none() {
            let client_oid = identity_domain::protocol::identifier::parse_client_id(&client_id)
                .map_err(token::error::ClientIdInvalid::map_source())?;
            let client = self
                .client_repo
                .find_by_oid(identity_domain::client::ClientOid::from_uuid(client_oid))
                .await
                .map_err(token::error::ClientLookupFailed::map_source())?
                .ok_or_else(|| token::error::ClientNotFound.into_error())?;
            if !client.metadata().settings.allow_public_client_flow {
                return Err(token::error::ClientAuthRequired.into_error());
            }
            if !client
                .metadata()
                .allows_token_endpoint_auth_method(TokenEndpointAuthMethod::None)
            {
                return self
                    .revoke_previously_public_token(client_oid, &params.token)
                    .await;
            }
        }
        let client = self
            .client_authentication
            .authenticate_client_request(
                &client_id,
                params.client_secret.as_deref(),
                params.client_secret_basic,
                params.client_assertion_type,
                params.client_assertion.as_deref(),
            )
            .await?;
        let methods = client.metadata();
        let valid_proof = if params.client_assertion.is_some() {
            params.client_secret.is_none()
                && params.client_assertion_type.is_some()
                && (methods
                    .allows_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretJwt)
                    || methods
                        .allows_token_endpoint_auth_method(TokenEndpointAuthMethod::PrivateKeyJwt))
        } else if params.client_secret.is_some() {
            methods.allows_token_endpoint_auth_method(if params.client_secret_basic {
                TokenEndpointAuthMethod::ClientSecretBasic
            } else {
                TokenEndpointAuthMethod::ClientSecretPost
            })
        } else {
            methods.allows_token_endpoint_auth_method(TokenEndpointAuthMethod::None)
        };
        if !valid_proof {
            return Err(token::error::ClientAuthRequired.into_error());
        }
        let request_mode = ClientAuthenticationMode::from_credentials(
            params.client_secret.is_some() || params.client_assertion.is_some(),
        );

        let client_oid_id = client.client().oid;
        if let Some(oid) = self.presented_refresh_token_oid(&params.token).await? {
            let record = self
                .grant_artifact_repo
                .find_by_oid(oid)
                .await
                .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
            if let Some(record) =
                record.filter(|record| record.type_ == ClientAuthorizationType::RefreshToken)
            {
                if record.client_oid != client_oid_id {
                    return Err(token::error::RefreshTokenClientMismatch.into_error());
                }
                let issued_mode = match &record.data {
                    ClientAuthorizationData::RefreshToken(data) => data.client_authentication_mode,
                    _ => None,
                };
                if effective_issued_mode(issued_mode, client.metadata()) != request_mode {
                    return Err(token::error::ClientAuthRequired.into_error());
                }
                self.grant_artifact_repo
                    .revoke_refresh_grant_for_client(oid, client_oid_id, Timestamp::now())
                    .await
                    .map_err(token::error::RevokeRefreshFailed::map_source())?;
                return Ok(());
            }
        }

        if let Some((oid, token_client_oid)) = self.verified_access_token_oid(&params.token).await?
        {
            let record = self
                .grant_artifact_repo
                .find_by_oid(oid)
                .await
                .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
            if let Some(record) = record.filter(|record| {
                record.type_ == ClientAuthorizationType::AccessToken
                    && record.client_oid.as_uuid() == token_client_oid
            }) {
                if record.client_oid != client_oid_id {
                    return Err(token::error::RefreshTokenClientMismatch.into_error());
                }
                let issued_mode = match &record.data {
                    ClientAuthorizationData::AccessToken(data) => data.client_authentication_mode,
                    _ => None,
                };
                if effective_issued_mode(issued_mode, client.metadata()) != request_mode {
                    return Err(token::error::ClientAuthRequired.into_error());
                }
                self.grant_artifact_repo
                    .revoke_access_token_for_client(oid, client_oid_id, Timestamp::now())
                    .await
                    .map_err(token::error::RevokeRefreshFailed::map_source())?;
            }
        }
        Ok(())
    }

    /// The presented token is the proof for a previously issued public grant
    /// after public authentication has been disabled for this client. Never
    /// accepts an unknown token, a token belonging to another client, or a
    /// token without an explicit persisted public mode.
    async fn revoke_previously_public_token(
        &self,
        client_oid: Uuid,
        token: &str,
    ) -> Result<(), AppError> {
        let client_oid_id = identity_domain::client::ClientOid::from_uuid(client_oid);
        if let Some(oid) = self.presented_refresh_token_oid(token).await? {
            let record = self
                .grant_artifact_repo
                .find_by_oid(oid)
                .await
                .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
            if let Some(record) = record
                && record.client_oid == client_oid_id
                && matches!(
                    record.data,
                    ClientAuthorizationData::RefreshToken(ref data)
                        if data.client_authentication_mode == Some(ClientAuthenticationMode::Public)
                )
            {
                self.grant_artifact_repo
                    .revoke_refresh_grant_for_client(oid, client_oid_id, Timestamp::now())
                    .await
                    .map_err(token::error::RevokeRefreshFailed::map_source())?;
                return Ok(());
            }
        }
        if let Some((oid, token_client_oid)) = self.verified_access_token_oid(token).await?
            && token_client_oid == client_oid
        {
            let record = self
                .grant_artifact_repo
                .find_by_oid(oid)
                .await
                .map_err(token::error::RefreshTokenLookupFailed::map_source())?;
            if let Some(record) = record
                && record.client_oid == client_oid_id
                && matches!(
                    record.data,
                    ClientAuthorizationData::AccessToken(ref data)
                        if data.client_authentication_mode == Some(ClientAuthenticationMode::Public)
                )
            {
                self.grant_artifact_repo
                    .revoke_access_token_for_client(oid, client_oid_id, Timestamp::now())
                    .await
                    .map_err(token::error::RevokeRefreshFailed::map_source())?;
                return Ok(());
            }
        }
        Err(token::error::ClientAuthRequired.into_error())
    }

    /// The record a presented refresh token names, or `None` when the token is
    /// not a refresh token of this server. Access tokens in JWT form contain `.`
    /// separators never occur in a protected payload.
    pub(super) async fn presented_refresh_token_oid(
        &self,
        token: &str,
    ) -> Result<Option<ClientAuthorizationOid>, AppError> {
        if token.contains('.') {
            return Ok(None);
        }
        self.presented_artifact_oid("refresh-token", token).await
    }

    /// The record a presented code or refresh token names, or `None` when the
    /// value was not issued by this server for `purpose`. Unreadable key
    /// material is an error: treating it as an unknown value would make clients
    /// discard a live credential, or report a revocation that never happened.
    pub(super) async fn presented_artifact_oid(
        &self,
        purpose: &str,
        value: &str,
    ) -> Result<Option<ClientAuthorizationOid>, AppError> {
        match self.data_protector.unprotect(purpose, value).await {
            Ok(bytes) => Ok(Uuid::from_slice(&bytes)
                .ok()
                .map(ClientAuthorizationOid::from_uuid)),
            Err(DataProtectionError::InvalidProtectedPayload) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn verified_access_token_oid(
        &self,
        token: &str,
    ) -> Result<Option<(ClientAuthorizationOid, Uuid)>, AppError> {
        if let Some(oid) = opaque_access_token_oid(&*self.data_protector, token).await? {
            return Ok(self
                .grant_artifact_repo
                .find_by_oid(oid)
                .await
                .map_err(token::error::RefreshTokenLookupFailed::map_source())?
                .map(|record| (oid, record.client_oid.as_uuid())));
        }
        Ok(self
            .verified_access_token_payload(token)
            .await?
            .and_then(|payload| {
                payload
                    .jwt_id()
                    .and_then(|value| {
                        identity_domain::protocol::identifier::parse_access_token_id(value)
                            .ok()
                            .map(|oid| ClientAuthorizationOid::from_uuid(oid.as_uuid()))
                    })
                    .zip(
                        payload
                            .claim(JwtClaimNames::CLIENT_ID)
                            .and_then(|value| value.as_str())
                            .and_then(|value| {
                                identity_domain::protocol::identifier::parse_client_id(value).ok()
                            }),
                    )
            }))
    }

    pub(super) async fn verified_access_token_payload(
        &self,
        token: &str,
    ) -> Result<Option<jwt::JwtPayload>, AppError> {
        let Some((alg, kid)) =
            crate::openid_connect::token_validation::decode_access_token_header_kid_alg(token)
        else {
            return Ok(None);
        };
        let key = match self.crypto.find_active_signing_key_by_kid(&kid, alg).await {
            Ok(key) => key,
            Err(crate::openid_connect::signing::SigningKeyLookupError::NoSigningKey) => None,
            Err(other) => return Err(token::error::KeyListFailed::map_source()(other)),
        };
        let Some(key) = key else {
            return Ok(None);
        };
        let issuer = self.provider_service.issuer()?;
        Ok(
            crate::openid_connect::token_validation::verify_jwt_with_key_and_expected_issuer(
                token,
                &key,
                alg,
                issuer.as_str(),
            )
            .map(|(payload, _)| payload),
        )
    }
}

fn effective_issued_mode(
    stored: Option<ClientAuthenticationMode>,
    metadata: &OpenIdConnectClientMetadata,
) -> ClientAuthenticationMode {
    stored.unwrap_or_else(|| {
        if metadata.effective_token_endpoint_auth_methods() == [TokenEndpointAuthMethod::None] {
            ClientAuthenticationMode::Public
        } else {
            ClientAuthenticationMode::Confidential
        }
    })
}
