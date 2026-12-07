use std::{error::Error, fmt, str::FromStr};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use uuid::Uuid;

use crate::{
    authentication::{AuthenticationContextClass, SessionOid},
    client::model::ClientOid,
    openid_connect::{
        AuthorizationRequestData, ClaimsRequest, CodeChallengeMethod,
        model::authorization_request::AuthorizationRequestParams,
    },
};

/// Transitional serde adapters for `SessionOid` and `AuthenticationContextClass`
/// in persisted JSON structs that are refactored in Commits 4–5.
pub(crate) mod transitional_auth_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
    use uuid::Uuid;

    use crate::authentication::{AuthenticationContextClass, SessionOid};

    pub(crate) mod session_oid {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            value: &SessionOid,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            value.as_uuid().serialize(serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<SessionOid, D::Error> {
            Uuid::deserialize(deserializer).map(SessionOid::from_uuid)
        }
    }

    pub(crate) mod opt_session_oid {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            value: &Option<SessionOid>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            value.map(|id| id.as_uuid()).serialize(serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<SessionOid>, D::Error> {
            Option::<Uuid>::deserialize(deserializer).map(|opt| opt.map(SessionOid::from_uuid))
        }
    }

    pub(crate) mod opt_acr {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            value: &Option<AuthenticationContextClass>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            value
                .map(AuthenticationContextClass::as_str)
                .serialize(serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<AuthenticationContextClass>, D::Error> {
            Option::<String>::deserialize(deserializer)?
                .map(|raw| raw.parse().map_err(D::Error::custom))
                .transpose()
        }
    }

    pub(crate) mod vec_acr {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            values: &[AuthenticationContextClass],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let strs: Vec<&str> = values.iter().map(|v| v.as_str()).collect();
            strs.serialize(serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<AuthenticationContextClass>, D::Error> {
            Vec::<String>::deserialize(deserializer)?
                .into_iter()
                .map(|raw| raw.parse().map_err(D::Error::custom))
                .collect()
        }
    }

    pub(crate) mod opt_vec_acr {
        use super::*;

        pub(crate) fn serialize<S: Serializer>(
            values: &Option<Vec<AuthenticationContextClass>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match values {
                Some(list) => {
                    let strs: Vec<&str> = list.iter().map(|v| v.as_str()).collect();
                    Some(strs).serialize(serializer)
                }
                None => Option::<Vec<&str>>::None.serialize(serializer),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<AuthenticationContextClass>>, D::Error> {
            Option::<Vec<String>>::deserialize(deserializer)?
                .map(|list| {
                    list.into_iter()
                        .map(|raw| raw.parse().map_err(D::Error::custom))
                        .collect()
                })
                .transpose()
        }
    }
}

pub use super::device::{
    DeviceAuthorizationApproval, DeviceAuthorizationData, DeviceAuthorizationRequestData,
    DevicePollOutcome, DeviceRequestStatus, DeviceRequestTransitionError,
    SLOW_DOWN_INCREMENT_SECONDS, USER_CODE_ALPHABET, USER_CODE_LENGTH, device_code_digest,
    format_user_code, normalize_user_code,
};

pub type ClientAuthorizationOid = Uuid;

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

/// Explicit access-token principal. A client OID is never stored as a user OID
/// and a machine token never carries a browser session. Legacy records that
/// omit the field deserialize as `User`.
#[derive(
    Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationCodeData {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub user_oid: String,
    #[serde(with = "transitional_auth_serde::session_oid")]
    pub session_oid: SessionOid,
    #[serde(default)]
    pub protected_session_id: Option<String>,
    #[serde(with = "transitional_auth_serde::opt_acr")]
    pub acr: Option<AuthenticationContextClass>,
    #[serde(default)]
    pub amr: Vec<String>,
    /// Classes the authorization request accepted, in order of preference;
    /// the reported `acr` is chosen from them at every issuance.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "transitional_auth_serde::vec_acr"
    )]
    pub acr_values: Vec<AuthenticationContextClass>,
    pub redirect_uri: String,
    #[serde(default = "default_redirect_uri_was_supplied")]
    pub redirect_uri_was_supplied: bool,
    pub auth_time: Option<i64>,
    pub claims: Option<ClaimsRequest>,
}

fn default_redirect_uri_was_supplied() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshTokenData {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    pub user_oid: String,
    /// Browser session the token was issued from; `None` for device issued
    /// tokens, which are bound to a device authorization relation instead.
    #[serde(default, with = "transitional_auth_serde::opt_session_oid")]
    pub session_oid: Option<SessionOid>,
    #[serde(default)]
    pub protected_session_id: Option<String>,
    pub auth_time: Option<i64>,
    #[serde(with = "transitional_auth_serde::opt_acr")]
    pub acr: Option<AuthenticationContextClass>,
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "transitional_auth_serde::vec_acr"
    )]
    pub acr_values: Vec<AuthenticationContextClass>,
    pub rotated_from: Option<String>,
    #[serde(default)]
    pub authorization_code_oid: Option<String>,
    /// Device authorization relation this token belongs to, when the token was
    /// not issued from a browser session.
    #[serde(default)]
    pub device_authorization_oid: Option<String>,
    /// Bound to the authentication mode used when this token was issued.
    /// Legacy records omit this field.
    #[serde(default)]
    pub client_authentication_mode: Option<ClientAuthenticationMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenData {
    pub scope: String,
    /// Actual API resource targets selected for this token. This is a real
    /// issuance fact (the same selection used for the JWT audience), not a
    /// record version or client identity. A client-ID audience is never
    /// fabricated into a resource; an empty list means OAuth resource omission.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    /// User subject for a human token; `None` for a machine token. A client OID
    /// is never stored here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_oid: Option<String>,
    /// Explicit principal kind. Legacy records without this field are human.
    #[serde(default)]
    pub principal: AccessTokenPrincipal,
    /// Browser session the token was issued from. `None` for machine tokens and
    /// for tokens issued from a device authorization relation, which is
    /// independent of the browser session that approved it (ADR 0004).
    #[serde(default, with = "transitional_auth_serde::opt_session_oid")]
    pub session_oid: Option<SessionOid>,
    #[serde(default)]
    pub protected_session_id: Option<String>,
    pub authorization_code_oid: Option<String>,
    #[serde(default)]
    pub refresh_token_oid: Option<String>,
    /// Device authorization relation the token was issued from, when the
    /// token was not issued from a browser session.
    #[serde(default)]
    pub device_authorization_oid: Option<String>,
    #[serde(default)]
    pub client_authentication_mode: Option<ClientAuthenticationMode>,
    /// OIDC `claims` request parameter the token was issued for. UserInfo
    /// honors its `userinfo` member; it is never copied into the JWT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<ClaimsRequest>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistrationAccessTokenData {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAuthorizationRequest {
    pub request: AuthorizationRequestData,
    #[serde(default)]
    pub interaction: AuthorizationInteractionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AuthorizationInteractionState {
    #[serde(with = "transitional_auth_serde::opt_session_oid")]
    pub selected_session_oid: Option<SessionOid>,
    #[serde(default)]
    pub selected_protected_session_id: Option<String>,
    pub selected_user_oid: Option<String>,
    pub selection_source: Option<SelectionSource>,
    #[serde(default)]
    pub consent_state: ConsentState,
    pub consent_decided_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Display, AsRefStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum SelectionSource {
    Auto,
    AccountPicker,
    FreshLogin,
    Reauthentication,
}

impl SelectionSource {
    /// Prevents a weaker interaction from replacing a completed login selection.
    pub fn can_replace(self, current: Option<Self>) -> bool {
        match current {
            Some(Self::Reauthentication) => self == Self::Reauthentication,
            Some(Self::FreshLogin) => self != Self::AccountPicker,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default, Display, AsRefStr)]
#[serde(rename_all = "snake_case")]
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
    fn legacy_access_tokens_default_to_a_human_principal() {
        let legacy = serde_json::json!({
            "scope": "openid user.read",
            "user_oid": "11111111-1111-1111-1111-111111111111",
            "authorization_code_oid": null
        });
        let data: super::AccessTokenData = serde_json::from_value(legacy).unwrap();
        assert_eq!(data.principal, AccessTokenPrincipal::User);
        assert_eq!(
            data.user_oid.as_deref(),
            Some("11111111-1111-1111-1111-111111111111")
        );
    }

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
