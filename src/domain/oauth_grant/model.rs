use std::{error::Error, fmt, str::FromStr};

use jiff::Timestamp;
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};

use super::{
    claims::ClaimsRequest,
    device::{DeviceAuthorizationData, DeviceAuthorizationRequestData},
    request::{AuthorizationRequestData, AuthorizationRequestParams, CodeChallengeMethod},
};
use crate::{
    authentication::{AuthenticationContextClass, SessionOid},
    client::ClientOid,
    global_id::{GlobalId, kind},
    user::UserOid,
};

pub type ClientAuthorizationOid = GlobalId<kind::ClientAuthorization>;
pub type AccessTokenOid = GlobalId<kind::AccessToken>;
pub type LogoutTokenOid = GlobalId<kind::LogoutToken>;

#[derive(Debug, Clone, PartialEq, Eq, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum ClientAuthorizationType {
    PushedAuthorizationRequest,
    AuthorizationRequest,
    AuthorizationCode,
    AccessToken,
    RefreshToken,
    RegistrationAccessToken,
    DeviceAuthorizationRequest,
    DeviceAuthorization,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseClientAuthorizationTypeError;

impl fmt::Display for ParseClientAuthorizationTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid client authorization type")
    }
}

impl Error for ParseClientAuthorizationTypeError {}

impl FromStr for ClientAuthorizationType {
    type Err = ParseClientAuthorizationTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or(ParseClientAuthorizationTypeError)
    }
}

/// Who an issued access token represents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccessTokenPrincipal {
    #[default]
    User,
    Client,
}

impl AccessTokenPrincipal {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Client => "client",
        }
    }

    #[must_use]
    pub const fn is_human(self) -> bool {
        matches!(self, Self::User)
    }

    #[must_use]
    pub const fn is_machine(self) -> bool {
        matches!(self, Self::Client)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCodeData {
    pub scope: String,
    pub resources: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub user_oid: UserOid,
    pub session_oid: SessionOid,
    pub protected_session_id: Option<String>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
    pub acr_values: Vec<AuthenticationContextClass>,
    pub redirect_uri: String,
    pub redirect_uri_was_supplied: bool,
    pub auth_time: Option<i64>,
    pub claims: Option<ClaimsRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTokenData {
    pub scope: String,
    pub resources: Vec<String>,
    pub user_oid: UserOid,
    pub session_oid: Option<SessionOid>,
    pub protected_session_id: Option<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
    pub acr_values: Vec<AuthenticationContextClass>,
    pub rotated_from: Option<ClientAuthorizationOid>,
    pub authorization_code_oid: Option<ClientAuthorizationOid>,
    pub device_authorization_oid: Option<ClientAuthorizationOid>,
    pub client_authentication_mode: Option<ClientAuthenticationMode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenData {
    pub scope: String,
    pub resources: Vec<String>,
    pub user_oid: Option<UserOid>,
    pub principal: AccessTokenPrincipal,
    pub session_oid: Option<SessionOid>,
    pub protected_session_id: Option<String>,
    pub authorization_code_oid: Option<ClientAuthorizationOid>,
    pub refresh_token_oid: Option<ClientAuthorizationOid>,
    pub device_authorization_oid: Option<ClientAuthorizationOid>,
    pub client_authentication_mode: Option<ClientAuthenticationMode>,
    pub claims: Option<ClaimsRequest>,
    /// Authentication the token was issued for. A JWT states the same values
    /// itself; an opaque token has only this record.
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: Vec<String>,
}

/// Whether the grant was issued to an unauthenticated public client or an
/// authenticated confidential client (RFC 6749 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthenticationMode {
    Public,
    Confidential,
}

impl ClientAuthenticationMode {
    #[must_use]
    pub const fn from_credentials(has_credentials: bool) -> Self {
        if has_credentials {
            Self::Confidential
        } else {
            Self::Public
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationAccessTokenData {
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAuthorizationRequest {
    pub request: AuthorizationRequestData,
    pub interaction: AuthorizationInteractionState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAuthorizationRequestData {
    pub request_uri_digest: String,
    pub parameters: AuthorizationRequestParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuthorizationData {
    PushedAuthorizationRequest(PushedAuthorizationRequestData),
    AuthorizationRequest(StoredAuthorizationRequest),
    AuthorizationCode(AuthorizationCodeData),
    AccessToken(AccessTokenData),
    RefreshToken(RefreshTokenData),
    RegistrationAccessToken(RegistrationAccessTokenData),
    DeviceAuthorizationRequest(DeviceAuthorizationRequestData),
    DeviceAuthorization(DeviceAuthorizationData),
}

impl ClientAuthorizationData {
    #[must_use]
    pub const fn authorization_type(&self) -> ClientAuthorizationType {
        match self {
            Self::PushedAuthorizationRequest(_) => {
                ClientAuthorizationType::PushedAuthorizationRequest
            }
            Self::AuthorizationRequest(_) => ClientAuthorizationType::AuthorizationRequest,
            Self::AuthorizationCode(_) => ClientAuthorizationType::AuthorizationCode,
            Self::AccessToken(_) => ClientAuthorizationType::AccessToken,
            Self::RefreshToken(_) => ClientAuthorizationType::RefreshToken,
            Self::RegistrationAccessToken(_) => ClientAuthorizationType::RegistrationAccessToken,
            Self::DeviceAuthorizationRequest(_) => {
                ClientAuthorizationType::DeviceAuthorizationRequest
            }
            Self::DeviceAuthorization(_) => ClientAuthorizationType::DeviceAuthorization,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthorizationInteractionState {
    pub selected_session_oid: Option<SessionOid>,
    pub selected_protected_session_id: Option<String>,
    pub selected_user_oid: Option<UserOid>,
    pub selection_source: Option<SelectionSource>,
    pub consent_state: ConsentState,
    pub consent_decided_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum SelectionSource {
    Auto,
    AccountPicker,
    FreshLogin,
    Reauthentication,
}

impl SelectionSource {
    /// Prevents a weaker interaction from replacing a completed login selection.
    #[must_use]
    pub fn can_replace(self, current: Option<Self>) -> bool {
        match current {
            Some(Self::Reauthentication) => self == Self::Reauthentication,
            Some(Self::FreshLogin) => self != Self::AccountPicker,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Display, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum ConsentState {
    #[default]
    Pending,
    Approved,
    Denied,
}

#[derive(Debug, Clone)]
pub struct ClientAuthorization {
    pub oid: ClientAuthorizationOid,
    pub client_oid: ClientOid,
    pub type_: ClientAuthorizationType,
    pub data: ClientAuthorizationData,
    pub expires_at: Timestamp,
    pub completed_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::AccessTokenPrincipal;
    use super::SelectionSource::{AccountPicker, Auto, FreshLogin, Reauthentication};

    #[test]
    fn machine_access_tokens_carry_no_user_or_session() {
        let data = super::AccessTokenData {
            scope: "management.session.read".to_owned(),
            resources: Vec::new(),
            user_oid: None,
            principal: AccessTokenPrincipal::Client,
            session_oid: None,
            protected_session_id: None,
            authorization_code_oid: None,
            refresh_token_oid: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
            claims: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        };
        assert!(data.principal.is_machine());
        assert!(data.user_oid.is_none());
        assert!(data.session_oid.is_none());
    }

    #[test]
    fn selection_transitions_preserve_stronger_authentication() {
        let incoming = [Auto, AccountPicker, FreshLogin, Reauthentication];
        for (current, expected) in [
            (None, [true, true, true, true]),
            (Some(Auto), [true, true, true, true]),
            (Some(AccountPicker), [true, true, true, true]),
            (Some(FreshLogin), [true, false, true, true]),
            (Some(Reauthentication), [false, false, false, true]),
        ] {
            for (next, allowed) in incoming.into_iter().zip(expected) {
                assert_eq!(
                    next.can_replace(current),
                    allowed,
                    "{current:?} -> {next:?}"
                );
            }
        }
    }
}
