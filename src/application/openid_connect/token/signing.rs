use identity_domain::{
    client::{AccessTokenFormat, OpenIdConnectClient},
    key::{JwaSigningAlgorithm, JwsAlgorithm},
    protocol::ScopeSet,
};

use crate::{
    error::codes::token,
    openid_connect::{
        client_encryption::ClientEncryptionError,
        signing::{
            AccessTokenJwtInput, IdTokenJwtInput, JwtSigningError, SigningKeyLookupError,
            sign_access_token_jwt, sign_id_token_jwt,
        },
        token_validation::protect_access_token,
    },
};

use super::*;

fn map_signing_key_error(error: SigningKeyLookupError) -> AppError {
    match error {
        SigningKeyLookupError::NoSigningKey => token::error::NoSigningKeyAvailable.into_error(),
        other => token::error::KeyListFailed::map_source()(other),
    }
}

pub(super) fn validate_id_token_auth_time(
    client: &OpenIdConnectClient,
    auth_time: Option<i64>,
) -> Result<(), AppError> {
    if client.metadata().require_auth_time == Some(true) && auth_time.is_none() {
        return Err(token::error::SignIdTokenFailed.into_error());
    }
    Ok(())
}

pub(super) fn id_token_standard_claims_scope(
    client: &OpenIdConnectClient,
    scope: &str,
) -> Result<Option<ScopeSet>, AppError> {
    if client.metadata().settings.include_scoped_claims_in_id_token {
        ScopeSet::parse(scope)
            .map(Some)
            .map_err(token::error::SignIdTokenFailed::map_source())
    } else {
        Ok(None)
    }
}

impl TokenService {
    pub(super) async fn load_configured_signing_key(
        &self,
        requested: Option<&[JwsAlgorithm]>,
    ) -> Result<(String, String, JwsAlgorithm), AppError> {
        self.crypto
            .load_configured_signing_key(requested)
            .await
            .map_err(map_signing_key_error)
    }

    #[cfg(test)]
    #[cfg(test)]
    pub(super) async fn load_signing_key(
        &self,
    ) -> Result<(String, String, JwaSigningAlgorithm), AppError> {
        self.crypto
            .load_default_signing_key()
            .await
            .map_err(map_signing_key_error)
    }

    pub(super) async fn load_access_token_signing_key(
        &self,
        configured_signing_key: &(String, String, JwsAlgorithm),
    ) -> Result<(String, String, JwaSigningAlgorithm), AppError> {
        self.crypto
            .load_access_token_signing_key(configured_signing_key)
            .await
            .map_err(map_signing_key_error)
    }

    pub(super) async fn issue_access_token(
        &self,
        input: AccessTokenJwtInput<'_>,
    ) -> Result<String, AppError> {
        if self.provider_service.access_token_format(input.client) == AccessTokenFormat::Opaque {
            return protect_access_token(&*self.data_protector, input.token_oid)
                .await
                .map_err(Into::into);
        }
        sign_access_token_jwt(input, self.provider_service.access_token_ttl_seconds())
            .await
            .map_err(|error| match error {
                JwtSigningError::ClientCredentialsDisallowed => {
                    token::error::ClientCredentialsScopeNotAllowed.into_error()
                }
                JwtSigningError::Join(source) => AppError::internal(source),
                JwtSigningError::RequireAuthTimeMissing | JwtSigningError::UnsupportedAlgorithm => {
                    token::error::SignAccessTokenFailed.into_error()
                }
                other => token::error::SignAccessTokenFailed::map_source()(other),
            })
    }

    pub(super) async fn sign_id_token(
        &self,
        input: IdTokenJwtInput<'_>,
    ) -> Result<String, AppError> {
        sign_id_token_jwt(input, self.provider_service.id_token_ttl_seconds())
            .await
            .map_err(|error| match error {
                JwtSigningError::Join(source) => AppError::internal(source),
                JwtSigningError::ClientCredentialsDisallowed
                | JwtSigningError::RequireAuthTimeMissing
                | JwtSigningError::UnsupportedAlgorithm => {
                    token::error::SignIdTokenFailed.into_error()
                }
                other => token::error::SignIdTokenFailed::map_source()(other),
            })
    }

    pub(super) async fn encrypt_token_for_client(
        &self,
        signed_jwt: &str,
        client: &OpenIdConnectClient,
    ) -> Result<String, AppError> {
        self.crypto
            .encrypt_id_token(signed_jwt, client)
            .await
            .map_err(|error| match error {
                ClientEncryptionError::KeyLookup(source) => {
                    token::error::EncryptionKeyNotFound::map_source()(source)
                }
                ClientEncryptionError::KeyNotFound => {
                    token::error::EncryptionKeyNotFound.into_error()
                }
                ClientEncryptionError::EncryptionFailed => {
                    token::error::EncryptionFailed.into_error()
                }
            })
    }
}
