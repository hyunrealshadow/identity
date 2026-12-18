use identity_domain::{
    client::AccessTokenFormat,
    key::{JwaSigningAlgorithm, JwsAlgorithm},
};

use crate::{
    error::codes::authorize,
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
        SigningKeyLookupError::NoSigningKey => authorize::error::StoreCodeFailed.into_error(),
        other => authorize::error::LoadRequestFailed::map_source()(other),
    }
}

fn map_jwt_sign_error(error: JwtSigningError) -> AppError {
    match error {
        JwtSigningError::Join(source) => AppError::internal(source),
        JwtSigningError::ClientCredentialsDisallowed
        | JwtSigningError::RequireAuthTimeMissing
        | JwtSigningError::UnsupportedAlgorithm => {
            authorize::error::SerializeCodeFailed.into_error()
        }
        other => authorize::error::SerializeCodeFailed::map_source()(other),
    }
}

impl AuthorizeService {
    pub(super) async fn load_id_token_signing_key_impl(
        &self,
        requested: Option<&[JwsAlgorithm]>,
    ) -> Result<(String, String, JwsAlgorithm), AppError> {
        self.crypto
            .load_configured_signing_key(requested)
            .await
            .map_err(map_signing_key_error)
    }

    pub(super) async fn load_access_token_signing_key_impl(
        &self,
        client: &OpenIdConnectClient,
    ) -> Result<(String, String, JwaSigningAlgorithm), AppError> {
        self.crypto
            .load_client_access_token_signing_key(client)
            .await
            .map_err(map_signing_key_error)
    }

    pub(super) async fn sign_id_token(
        &self,
        input: IdTokenJwtInput<'_>,
    ) -> Result<String, AppError> {
        sign_id_token_jwt(input, self.provider_service.id_token_ttl_seconds())
            .await
            .map_err(map_jwt_sign_error)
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
            .map_err(map_jwt_sign_error)
    }

    pub(super) async fn encrypt_id_token_for_client(
        &self,
        signed_jwt: &str,
        client: &OpenIdConnectClient,
    ) -> Result<String, AppError> {
        self.crypto
            .encrypt_id_token(signed_jwt, client)
            .await
            .map_err(|error| match error {
                ClientEncryptionError::KeyLookup(source) => {
                    authorize::error::EncryptionKeyNotFound::map_source()(source)
                }
                ClientEncryptionError::KeyNotFound => {
                    authorize::error::EncryptionKeyNotFound.into_error()
                }
                ClientEncryptionError::EncryptionFailed => {
                    authorize::error::EncryptionFailed.into_error()
                }
            })
    }
}
