use std::borrow::Cow;

use http::{HeaderMap, HeaderValue};
use identity_application::error::{
    AppError, ErrorCode,
    codes::{common::CommonErrorCode, token::TokenErrorCode},
    kind::ErrorKind,
};

use super::super::error::{Rfc6749Error, basic_challenge, protocol_error};

protocol_error! {
    /// Token endpoint error wrapper: RFC 6749 §5.2 JSON with the spec-mandated
    /// status codes (e.g. `invalid_client` → 401).
    pub(in crate::controllers::oauth2) struct TokenWebError;
}

impl Rfc6749Error for TokenWebError {
    const LOG_MESSAGE: &'static str = "token endpoint request failed";

    fn app_error(&self) -> &AppError {
        &self.0
    }

    fn rfc6749_error_code(&self) -> Cow<'static, str> {
        Cow::Borrowed(token_error_code(&self.0))
    }
}

pub(in crate::controllers::oauth2) fn is_client_auth_token_error(code: TokenErrorCode) -> bool {
    token_code_to_rfc6749(code) == "invalid_client"
}

fn token_code_to_rfc6749(code: TokenErrorCode) -> &'static str {
    match code {
        TokenErrorCode::ClientIdRequired
        | TokenErrorCode::RefreshTokenSubMissing
        | TokenErrorCode::RefreshTokenUseMissing
        | TokenErrorCode::RefreshTokenUseInvalid
        | TokenErrorCode::RefreshTokenSubInvalid
        | TokenErrorCode::PkceMethodUnsupported => "invalid_request",
        TokenErrorCode::AuthCodeNotFound
        | TokenErrorCode::CodeClientMismatch
        | TokenErrorCode::AuthCodeInvalid
        | TokenErrorCode::AuthCodeRevoked
        | TokenErrorCode::AuthCodeExpired
        | TokenErrorCode::AuthCodeSessionNotFound
        | TokenErrorCode::AuthCodeSessionInactive
        | TokenErrorCode::AuthCodeSessionRevoked
        | TokenErrorCode::AuthCodeSessionExpired
        | TokenErrorCode::AuthCodeSessionUserMismatch
        | TokenErrorCode::AuthCodeClaimFailed
        | TokenErrorCode::RedirectUriMismatch
        | TokenErrorCode::CodeVerifierRequired
        | TokenErrorCode::AuthCodeUserNotFound
        | TokenErrorCode::RefreshTokenNotFound
        | TokenErrorCode::RefreshTokenInvalid
        | TokenErrorCode::RefreshTokenClientMismatch
        | TokenErrorCode::RefreshTokenUserNotFound
        | TokenErrorCode::RefreshTokenVerifyFailed
        | TokenErrorCode::PkceVerifierMismatch
        | TokenErrorCode::DeviceCodeNotFound
        | TokenErrorCode::DeviceCodeClientMismatch
        | TokenErrorCode::DeviceCodeUserNotFound
        | TokenErrorCode::DeviceRequestStateInvalid => "invalid_grant",
        TokenErrorCode::RefreshScopeNotAllowed
        | TokenErrorCode::ClientCredentialsScopeNotAllowed => "invalid_scope",
        TokenErrorCode::UnsupportedGrantType => "unsupported_grant_type",
        TokenErrorCode::ClientGrantNotAllowed => "unauthorized_client",
        TokenErrorCode::DeviceCodePending => "authorization_pending",
        TokenErrorCode::DeviceCodeSlowDown => "slow_down",
        TokenErrorCode::DeviceCodeDenied | TokenErrorCode::DeviceCodeRevoked => "access_denied",
        TokenErrorCode::DeviceCodeExpired => "expired_token",
        TokenErrorCode::CodeLookupFailed
        | TokenErrorCode::AuthCodeSessionLookupFailed
        | TokenErrorCode::DeserializeCodeFailed
        | TokenErrorCode::StoredUserOidInvalid
        | TokenErrorCode::UserLookupFailed
        | TokenErrorCode::RevokeCodeFailed
        | TokenErrorCode::RefreshTokenLookupFailed
        | TokenErrorCode::DeserializeRefreshFailed
        | TokenErrorCode::RevokeRefreshFailed
        | TokenErrorCode::KeyListFailed
        | TokenErrorCode::NoSigningKeyAvailable
        | TokenErrorCode::ClientLookupFailed
        | TokenErrorCode::CredentialLookupFailed
        | TokenErrorCode::SignAccessTokenFailed
        | TokenErrorCode::SignIdTokenFailed
        | TokenErrorCode::SignRefreshTokenFailed
        | TokenErrorCode::SerializeRefreshFailed
        | TokenErrorCode::StoreRefreshFailed
        | TokenErrorCode::EncryptionKeyNotFound
        | TokenErrorCode::EncryptionFailed
        | TokenErrorCode::DeviceRequestLookupFailed
        | TokenErrorCode::DeviceRelationLookupFailed
        | TokenErrorCode::DeviceRedemptionFailed => "server_error",
        TokenErrorCode::ClientIdInvalid
        | TokenErrorCode::ClientNotFound
        | TokenErrorCode::ClientCredentialsInvalid
        | TokenErrorCode::ClientAuthRequired
        | TokenErrorCode::AssertionIssMissing
        | TokenErrorCode::AssertionSubMissing
        | TokenErrorCode::AssertionIssSubMismatch
        | TokenErrorCode::AssertionAudMismatch
        | TokenErrorCode::AssertionExpired
        | TokenErrorCode::AssertionNotYetValid
        | TokenErrorCode::AssertionHeaderInvalid
        | TokenErrorCode::AssertionVerifyFailed
        | TokenErrorCode::AssertionAlgUnsupported
        | TokenErrorCode::AssertionKeyInvalid => "invalid_client",
    }
}

pub(in crate::controllers::oauth2) fn token_error_code(error: &AppError) -> &'static str {
    match error.error_code() {
        ErrorCode::Token(code) => token_code_to_rfc6749(code),
        ErrorCode::Common(CommonErrorCode::InvalidScope) => "invalid_scope",
        ErrorCode::Common(CommonErrorCode::InvalidTarget) => "invalid_target",
        _ => match error.kind() {
            ErrorKind::Validation => "invalid_request",
            _ => "server_error",
        },
    }
}

fn inspection_error_code(error: &AppError) -> &'static str {
    match error.error_code() {
        ErrorCode::Token(code) if is_client_auth_token_error(code) => "invalid_client",
        _ if error.kind() == ErrorKind::Internal => "server_error",
        _ => "invalid_request",
    }
}

protocol_error! {
    /// Introspection endpoint error wrapper.
    pub(super) struct IntrospectionWebError;
}

impl Rfc6749Error for IntrospectionWebError {
    const LOG_MESSAGE: &'static str = "token introspection request failed";

    fn app_error(&self) -> &AppError {
        &self.0
    }

    fn rfc6749_error_code(&self) -> Cow<'static, str> {
        Cow::Borrowed(inspection_error_code(&self.0))
    }

    fn challenge(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        basic_challenge(self, headers, "Basic realm=\"oauth2/introspect\"")
    }
}

protocol_error! {
    /// Revocation endpoint error wrapper.
    pub(super) struct RevocationWebError;
}

impl Rfc6749Error for RevocationWebError {
    const LOG_MESSAGE: &'static str = "token revocation request failed";

    fn app_error(&self) -> &AppError {
        &self.0
    }

    fn rfc6749_error_code(&self) -> Cow<'static, str> {
        Cow::Borrowed(inspection_error_code(&self.0))
    }

    fn challenge(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        basic_challenge(self, headers, "Basic realm=\"oauth2/revoke\"")
    }
}
