//! PostgreSQL JSONB codec for `client_authorization` grant artifact payloads.

use std::collections::HashSet;

use super::{query_error, query_failed};
use crate::database::entity::client_authorization;
use identity_application::openid_connect::claims_wire::{
    ClaimsRequestWire, parse_claims_request, serialize_claims_request,
};
use identity_domain::{
    authentication::{AuthenticationContextClass, LoginOid, SessionOid},
    client::ClientOid,
    oauth_grant::{
        AccessTokenData, AccessTokenPrincipal, AuthorizationCodeData,
        AuthorizationInteractionState, AuthorizationRequestData, AuthorizationRequestParams,
        ClientAuthenticationMode, ClientAuthorization, ClientAuthorizationData,
        ClientAuthorizationOid, ClientAuthorizationType, CodeChallengeMethod, ConsentState,
        DeviceAuthorizationApproval, DeviceAuthorizationData, DeviceAuthorizationRequestData,
        DeviceRequestStatus, GrantArtifactRepositoryError, PromptValue,
        PushedAuthorizationRequestData, RefreshTokenData, RegistrationAccessTokenData,
        ResponseMode, ResponseType, SelectionSource, StoredAuthorizationRequest,
    },
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::DbErr;
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_value, to_value};
use uuid::Uuid;

const WITHDRAWN_MARKER: &str = "_authority_withdrawn";

fn default_true() -> bool {
    true
}

fn parse_uuid(raw: &str, op: &'static str) -> Result<Uuid, GrantArtifactRepositoryError> {
    Uuid::parse_str(raw).map_err(query_error(op))
}

fn parse_client_id(raw: &str) -> Result<ClientOid, GrantArtifactRepositoryError> {
    Uuid::parse_str(raw)
        .map(ClientOid::from_uuid)
        .or_else(|_| ClientOid::decode(raw))
        .map_err(|_| {
            query_failed(
                "oauth_grant.codec.client_id",
                DbErr::Type("invalid authorization request client_id".into()),
            )
        })
}

fn parse_prompt(
    raw: Option<String>,
) -> Result<Option<HashSet<PromptValue>>, GrantArtifactRepositoryError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut prompt = HashSet::new();
    for token in raw.split_whitespace() {
        let value = token.parse::<PromptValue>().map_err(|_| {
            query_failed(
                "oauth_grant.codec.prompt",
                DbErr::Type(format!("invalid prompt value: {token}")),
            )
        })?;
        prompt.insert(value);
    }
    Ok(if prompt.is_empty() {
        None
    } else {
        Some(prompt)
    })
}

fn serialize_prompt(prompt: Option<&HashSet<PromptValue>>) -> Option<String> {
    prompt.and_then(|set| {
        if set.is_empty() {
            return None;
        }
        let mut tokens: Vec<&str> = set.iter().map(AsRef::as_ref).collect();
        tokens.sort_unstable();
        Some(tokens.join(" "))
    })
}

fn parse_acr(
    raw: Option<String>,
) -> Result<Option<AuthenticationContextClass>, GrantArtifactRepositoryError> {
    raw.map(|value| {
        value.parse::<AuthenticationContextClass>().map_err(|_| {
            query_failed(
                "oauth_grant.codec.acr",
                DbErr::Type(format!("invalid acr: {value}")),
            )
        })
    })
    .transpose()
}

fn parse_acr_list(
    raw: Vec<String>,
) -> Result<Vec<AuthenticationContextClass>, GrantArtifactRepositoryError> {
    raw.into_iter()
        .map(|value| {
            value.parse::<AuthenticationContextClass>().map_err(|_| {
                query_failed(
                    "oauth_grant.codec.acr",
                    DbErr::Type(format!("invalid acr: {value}")),
                )
            })
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SelectionSourceWire {
    Auto,
    AccountPicker,
    FreshLogin,
    Reauthentication,
}

impl From<SelectionSource> for SelectionSourceWire {
    fn from(value: SelectionSource) -> Self {
        match value {
            SelectionSource::Auto => Self::Auto,
            SelectionSource::AccountPicker => Self::AccountPicker,
            SelectionSource::FreshLogin => Self::FreshLogin,
            SelectionSource::Reauthentication => Self::Reauthentication,
        }
    }
}

impl From<SelectionSourceWire> for SelectionSource {
    fn from(value: SelectionSourceWire) -> Self {
        match value {
            SelectionSourceWire::Auto => Self::Auto,
            SelectionSourceWire::AccountPicker => Self::AccountPicker,
            SelectionSourceWire::FreshLogin => Self::FreshLogin,
            SelectionSourceWire::Reauthentication => Self::Reauthentication,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ConsentStateWire {
    #[default]
    Pending,
    Approved,
    Denied,
}

impl From<ConsentState> for ConsentStateWire {
    fn from(value: ConsentState) -> Self {
        match value {
            ConsentState::Pending => Self::Pending,
            ConsentState::Approved => Self::Approved,
            ConsentState::Denied => Self::Denied,
        }
    }
}

impl From<ConsentStateWire> for ConsentState {
    fn from(value: ConsentStateWire) -> Self {
        match value {
            ConsentStateWire::Pending => Self::Pending,
            ConsentStateWire::Approved => Self::Approved,
            ConsentStateWire::Denied => Self::Denied,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AccessTokenPrincipalWire {
    #[default]
    User,
    Client,
}

impl From<AccessTokenPrincipal> for AccessTokenPrincipalWire {
    fn from(value: AccessTokenPrincipal) -> Self {
        match value {
            AccessTokenPrincipal::User => Self::User,
            AccessTokenPrincipal::Client => Self::Client,
        }
    }
}

impl From<AccessTokenPrincipalWire> for AccessTokenPrincipal {
    fn from(value: AccessTokenPrincipalWire) -> Self {
        match value {
            AccessTokenPrincipalWire::User => Self::User,
            AccessTokenPrincipalWire::Client => Self::Client,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClientAuthenticationModeWire {
    Confidential,
    Public,
}

impl From<ClientAuthenticationMode> for ClientAuthenticationModeWire {
    fn from(value: ClientAuthenticationMode) -> Self {
        match value {
            ClientAuthenticationMode::Confidential => Self::Confidential,
            ClientAuthenticationMode::Public => Self::Public,
        }
    }
}

impl From<ClientAuthenticationModeWire> for ClientAuthenticationMode {
    fn from(value: ClientAuthenticationModeWire) -> Self {
        match value {
            ClientAuthenticationModeWire::Confidential => Self::Confidential,
            ClientAuthenticationModeWire::Public => Self::Public,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DeviceRequestStatusWire {
    Pending,
    Approved,
    Denied,
    Consumed,
}

impl From<DeviceRequestStatus> for DeviceRequestStatusWire {
    fn from(value: DeviceRequestStatus) -> Self {
        match value {
            DeviceRequestStatus::Pending => Self::Pending,
            DeviceRequestStatus::Approved => Self::Approved,
            DeviceRequestStatus::Denied => Self::Denied,
            DeviceRequestStatus::Consumed => Self::Consumed,
        }
    }
}

impl From<DeviceRequestStatusWire> for DeviceRequestStatus {
    fn from(value: DeviceRequestStatusWire) -> Self {
        match value {
            DeviceRequestStatusWire::Pending => Self::Pending,
            DeviceRequestStatusWire::Approved => Self::Approved,
            DeviceRequestStatusWire::Denied => Self::Denied,
            DeviceRequestStatusWire::Consumed => Self::Consumed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizationRequestParamsWire {
    #[serde(default)]
    resources: Vec<String>,
    client_id: String,
    response_type: String,
    #[serde(default)]
    response_mode: Option<String>,
    redirect_uri: String,
    scope: String,
    state: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    display: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    max_age: Option<String>,
    #[serde(default)]
    ui_locales: Option<String>,
    #[serde(default)]
    claims_locales: Option<String>,
    #[serde(default)]
    id_token_hint: Option<String>,
    #[serde(default)]
    login_hint: Option<String>,
    #[serde(default)]
    acr_values: Option<String>,
    #[serde(default)]
    claims: Option<String>,
    #[serde(default)]
    request: Option<String>,
    #[serde(default)]
    request_uri: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
}

impl From<&AuthorizationRequestParams> for AuthorizationRequestParamsWire {
    fn from(value: &AuthorizationRequestParams) -> Self {
        Self {
            resources: value.resources.clone(),
            client_id: value.client_id.clone(),
            response_type: value.response_type.clone(),
            response_mode: value.response_mode.clone(),
            redirect_uri: value.redirect_uri.clone(),
            scope: value.scope.clone(),
            state: value.state.clone(),
            nonce: value.nonce.clone(),
            display: value.display.clone(),
            prompt: value.prompt.clone(),
            max_age: value.max_age.clone(),
            ui_locales: value.ui_locales.clone(),
            claims_locales: value.claims_locales.clone(),
            id_token_hint: value.id_token_hint.clone(),
            login_hint: value.login_hint.clone(),
            acr_values: value.acr_values.clone(),
            claims: value.claims.clone(),
            request: value.request.clone(),
            request_uri: value.request_uri.clone(),
            code_challenge: value.code_challenge.clone(),
            code_challenge_method: value.code_challenge_method.clone(),
        }
    }
}

impl From<AuthorizationRequestParamsWire> for AuthorizationRequestParams {
    fn from(value: AuthorizationRequestParamsWire) -> Self {
        Self {
            resources: value.resources,
            client_id: value.client_id,
            response_type: value.response_type,
            response_mode: value.response_mode,
            redirect_uri: value.redirect_uri,
            scope: value.scope,
            state: value.state,
            nonce: value.nonce,
            display: value.display,
            prompt: value.prompt,
            max_age: value.max_age,
            ui_locales: value.ui_locales,
            claims_locales: value.claims_locales,
            id_token_hint: value.id_token_hint,
            login_hint: value.login_hint,
            acr_values: value.acr_values,
            claims: value.claims,
            request: value.request,
            request_uri: value.request_uri,
            code_challenge: value.code_challenge,
            code_challenge_method: value.code_challenge_method,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushedAuthorizationRequestDataWire {
    request_uri_digest: String,
    parameters: AuthorizationRequestParamsWire,
}

impl From<&PushedAuthorizationRequestData> for PushedAuthorizationRequestDataWire {
    fn from(value: &PushedAuthorizationRequestData) -> Self {
        Self {
            request_uri_digest: value.request_uri_digest.clone(),
            parameters: AuthorizationRequestParamsWire::from(&value.parameters),
        }
    }
}

impl From<PushedAuthorizationRequestDataWire> for PushedAuthorizationRequestData {
    fn from(value: PushedAuthorizationRequestDataWire) -> Self {
        Self {
            request_uri_digest: value.request_uri_digest,
            parameters: value.parameters.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizationRequestDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    response_type: String,
    #[serde(default)]
    response_mode: Option<String>,
    client_id: String,
    redirect_uri: String,
    #[serde(default = "default_true")]
    redirect_uri_was_supplied: bool,
    scope: String,
    state: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    max_age: Option<i32>,
    #[serde(default)]
    login_hint: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    acr_values: Option<Vec<String>>,
    #[serde(default)]
    claims: Option<String>,
    #[serde(default)]
    ui_locales: Option<Vec<String>>,
}

impl AuthorizationRequestDataWire {
    fn try_from_domain(
        value: &AuthorizationRequestData,
    ) -> Result<Self, GrantArtifactRepositoryError> {
        let claims = value
            .claims
            .as_ref()
            .map(serialize_claims_request)
            .transpose()
            .map_err(query_error("oauth_grant.codec.serialize_request_claims"))?;
        Ok(Self {
            resources: value.resources.clone(),
            response_type: value.response_type.to_string(),
            response_mode: value.response_mode.as_ref().map(ToString::to_string),
            client_id: value.client_id.as_uuid().to_string(),
            redirect_uri: value.redirect_uri.clone(),
            redirect_uri_was_supplied: value.redirect_uri_was_supplied,
            scope: value.scope.clone(),
            state: value.state.clone(),
            nonce: value.nonce.clone(),
            prompt: serialize_prompt(value.prompt.as_ref()),
            max_age: value.max_age,
            login_hint: value.login_hint.clone(),
            code_challenge: value.code_challenge.clone(),
            code_challenge_method: value
                .code_challenge_method
                .as_ref()
                .map(ToString::to_string),
            acr_values: value
                .acr_values
                .as_ref()
                .map(|values| values.iter().map(|acr| acr.as_str().to_owned()).collect()),
            claims,
            ui_locales: value.ui_locales.clone(),
        })
    }

    fn try_into_domain(self) -> Result<AuthorizationRequestData, GrantArtifactRepositoryError> {
        let response_type = self.response_type.parse::<ResponseType>().map_err(|_| {
            query_failed(
                "oauth_grant.codec.response_type",
                DbErr::Type("invalid response_type".into()),
            )
        })?;
        let response_mode = self
            .response_mode
            .map(|raw| {
                raw.parse::<ResponseMode>().map_err(|_| {
                    query_failed(
                        "oauth_grant.codec.response_mode",
                        DbErr::Type("invalid response_mode".into()),
                    )
                })
            })
            .transpose()?;
        let code_challenge_method = self
            .code_challenge_method
            .map(|raw| {
                raw.parse::<CodeChallengeMethod>().map_err(|_| {
                    query_failed(
                        "oauth_grant.codec.code_challenge_method",
                        DbErr::Type("invalid code_challenge_method".into()),
                    )
                })
            })
            .transpose()?;
        let claims = self
            .claims
            .as_deref()
            .map(parse_claims_request)
            .transpose()
            .map_err(query_error("oauth_grant.codec.parse_request_claims"))?;
        let acr_values = self.acr_values.map(parse_acr_list).transpose()?;

        Ok(AuthorizationRequestData {
            resources: self.resources,
            response_type,
            response_mode,
            client_id: parse_client_id(&self.client_id)?,
            redirect_uri: self.redirect_uri,
            redirect_uri_was_supplied: self.redirect_uri_was_supplied,
            scope: self.scope,
            state: self.state,
            nonce: self.nonce,
            prompt: parse_prompt(self.prompt)?,
            max_age: self.max_age,
            login_hint: self.login_hint,
            code_challenge: self.code_challenge,
            code_challenge_method,
            acr_values,
            claims,
            ui_locales: self.ui_locales,
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuthorizationInteractionStateWire {
    #[serde(default)]
    selected_session_oid: Option<Uuid>,
    #[serde(default)]
    selected_protected_session_id: Option<String>,
    #[serde(default)]
    selected_user_oid: Option<String>,
    #[serde(default)]
    selection_source: Option<SelectionSourceWire>,
    #[serde(default)]
    consent_state: ConsentStateWire,
    #[serde(default)]
    consent_decided_at: Option<String>,
}

impl From<&AuthorizationInteractionState> for AuthorizationInteractionStateWire {
    fn from(value: &AuthorizationInteractionState) -> Self {
        Self {
            selected_session_oid: value.selected_session_oid.map(|oid| oid.as_uuid()),
            selected_protected_session_id: value.selected_protected_session_id.clone(),
            selected_user_oid: value.selected_user_oid.map(|oid| oid.as_uuid().to_string()),
            selection_source: value.selection_source.map(Into::into),
            consent_state: value.consent_state.into(),
            consent_decided_at: value.consent_decided_at.clone(),
        }
    }
}

impl AuthorizationInteractionStateWire {
    fn try_into_domain(
        self,
    ) -> Result<AuthorizationInteractionState, GrantArtifactRepositoryError> {
        let selected_user_oid = self
            .selected_user_oid
            .as_deref()
            .map(|raw| parse_uuid(raw, "oauth_grant.codec.selected_user_oid"))
            .transpose()?
            .map(UserOid::from_uuid);
        Ok(AuthorizationInteractionState {
            selected_session_oid: self.selected_session_oid.map(SessionOid::from_uuid),
            selected_protected_session_id: self.selected_protected_session_id,
            selected_user_oid,
            selection_source: self.selection_source.map(Into::into),
            consent_state: self.consent_state.into(),
            consent_decided_at: self.consent_decided_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAuthorizationRequestWire {
    request: AuthorizationRequestDataWire,
    #[serde(default)]
    interaction: AuthorizationInteractionStateWire,
}

impl StoredAuthorizationRequestWire {
    fn try_from_domain(
        value: &StoredAuthorizationRequest,
    ) -> Result<Self, GrantArtifactRepositoryError> {
        Ok(Self {
            request: AuthorizationRequestDataWire::try_from_domain(&value.request)?,
            interaction: AuthorizationInteractionStateWire::from(&value.interaction),
        })
    }

    fn try_into_domain(self) -> Result<StoredAuthorizationRequest, GrantArtifactRepositoryError> {
        Ok(StoredAuthorizationRequest {
            request: self.request.try_into_domain()?,
            interaction: self.interaction.try_into_domain()?,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizationCodeDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    scope: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    user_oid: String,
    session_oid: Uuid,
    #[serde(default)]
    protected_session_id: Option<String>,
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acr_values: Vec<String>,
    redirect_uri: String,
    #[serde(default = "default_true")]
    redirect_uri_was_supplied: bool,
    #[serde(default)]
    auth_time: Option<i64>,
    #[serde(default)]
    claims: Option<ClaimsRequestWire>,
}

impl From<&AuthorizationCodeData> for AuthorizationCodeDataWire {
    fn from(value: &AuthorizationCodeData) -> Self {
        Self {
            resources: value.resources.clone(),
            scope: value.scope.clone(),
            nonce: value.nonce.clone(),
            code_challenge: value.code_challenge.clone(),
            code_challenge_method: value
                .code_challenge_method
                .as_ref()
                .map(ToString::to_string),
            user_oid: value.user_oid.as_uuid().to_string(),
            session_oid: value.session_oid.as_uuid(),
            protected_session_id: value.protected_session_id.clone(),
            acr: value.acr.map(|acr| acr.as_str().to_owned()),
            amr: value.amr.clone(),
            acr_values: value
                .acr_values
                .iter()
                .map(|acr| acr.as_str().to_owned())
                .collect(),
            redirect_uri: value.redirect_uri.clone(),
            redirect_uri_was_supplied: value.redirect_uri_was_supplied,
            auth_time: value.auth_time,
            claims: value.claims.as_ref().map(ClaimsRequestWire::from),
        }
    }
}

impl AuthorizationCodeDataWire {
    fn try_into_domain(self) -> Result<AuthorizationCodeData, GrantArtifactRepositoryError> {
        let code_challenge_method = self
            .code_challenge_method
            .map(|raw| {
                raw.parse::<CodeChallengeMethod>().map_err(|_| {
                    query_failed(
                        "oauth_grant.codec.code_challenge_method",
                        DbErr::Type("invalid code_challenge_method".into()),
                    )
                })
            })
            .transpose()?;
        let user_oid =
            UserOid::from_uuid(parse_uuid(&self.user_oid, "oauth_grant.codec.user_oid")?);
        Ok(AuthorizationCodeData {
            resources: self.resources,
            scope: self.scope,
            nonce: self.nonce,
            code_challenge: self.code_challenge,
            code_challenge_method,
            user_oid,
            session_oid: SessionOid::from_uuid(self.session_oid),
            protected_session_id: self.protected_session_id,
            acr: parse_acr(self.acr)?,
            amr: self.amr,
            acr_values: parse_acr_list(self.acr_values)?,
            redirect_uri: self.redirect_uri,
            redirect_uri_was_supplied: self.redirect_uri_was_supplied,
            auth_time: self.auth_time,
            claims: self.claims.map(Into::into),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessTokenDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_oid: Option<String>,
    #[serde(default)]
    principal: AccessTokenPrincipalWire,
    #[serde(default)]
    session_oid: Option<Uuid>,
    #[serde(default)]
    protected_session_id: Option<String>,
    #[serde(default)]
    authorization_code_oid: Option<String>,
    #[serde(default)]
    refresh_token_oid: Option<String>,
    #[serde(default)]
    device_authorization_oid: Option<String>,
    #[serde(default)]
    client_authentication_mode: Option<ClientAuthenticationModeWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claims: Option<ClaimsRequestWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_time: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    amr: Vec<String>,
}

impl From<&AccessTokenData> for AccessTokenDataWire {
    fn from(value: &AccessTokenData) -> Self {
        Self {
            resources: value.resources.clone(),
            scope: value.scope.clone(),
            user_oid: value.user_oid.map(|oid| oid.as_uuid().to_string()),
            principal: value.principal.into(),
            session_oid: value.session_oid.map(|oid| oid.as_uuid()),
            protected_session_id: value.protected_session_id.clone(),
            authorization_code_oid: value
                .authorization_code_oid
                .map(|oid| oid.as_uuid().to_string()),
            refresh_token_oid: value.refresh_token_oid.map(|oid| oid.as_uuid().to_string()),
            device_authorization_oid: value
                .device_authorization_oid
                .map(|oid| oid.as_uuid().to_string()),
            client_authentication_mode: value.client_authentication_mode.map(Into::into),
            claims: value.claims.as_ref().map(ClaimsRequestWire::from),
            auth_time: value.auth_time,
            acr: value.acr.map(|acr| acr.as_str().to_owned()),
            amr: value.amr.clone(),
        }
    }
}

impl AccessTokenDataWire {
    fn try_into_domain(self) -> Result<AccessTokenData, GrantArtifactRepositoryError> {
        Ok(AccessTokenData {
            resources: self.resources,
            scope: self.scope,
            user_oid: self
                .user_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.user_oid"))
                .transpose()?
                .map(UserOid::from_uuid),
            principal: self.principal.into(),
            session_oid: self.session_oid.map(SessionOid::from_uuid),
            protected_session_id: self.protected_session_id,
            authorization_code_oid: self
                .authorization_code_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.authorization_code_oid"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            refresh_token_oid: self
                .refresh_token_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.refresh_token_oid"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            device_authorization_oid: self
                .device_authorization_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.device_authorization_oid"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            client_authentication_mode: self.client_authentication_mode.map(Into::into),
            claims: self.claims.map(Into::into),
            auth_time: self.auth_time,
            acr: parse_acr(self.acr)?,
            amr: self.amr,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshTokenDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    scope: String,
    user_oid: String,
    #[serde(default)]
    session_oid: Option<Uuid>,
    #[serde(default)]
    protected_session_id: Option<String>,
    #[serde(default)]
    auth_time: Option<i64>,
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acr_values: Vec<String>,
    #[serde(default)]
    rotated_from: Option<String>,
    #[serde(default)]
    authorization_code_oid: Option<String>,
    #[serde(default)]
    device_authorization_oid: Option<String>,
    #[serde(default)]
    client_authentication_mode: Option<ClientAuthenticationModeWire>,
}

impl From<&RefreshTokenData> for RefreshTokenDataWire {
    fn from(value: &RefreshTokenData) -> Self {
        Self {
            resources: value.resources.clone(),
            scope: value.scope.clone(),
            user_oid: value.user_oid.as_uuid().to_string(),
            session_oid: value.session_oid.map(|oid| oid.as_uuid()),
            protected_session_id: value.protected_session_id.clone(),
            auth_time: value.auth_time,
            acr: value.acr.map(|acr| acr.as_str().to_owned()),
            amr: value.amr.clone(),
            acr_values: value
                .acr_values
                .iter()
                .map(|acr| acr.as_str().to_owned())
                .collect(),
            rotated_from: value.rotated_from.map(|oid| oid.as_uuid().to_string()),
            authorization_code_oid: value
                .authorization_code_oid
                .map(|oid| oid.as_uuid().to_string()),
            device_authorization_oid: value
                .device_authorization_oid
                .map(|oid| oid.as_uuid().to_string()),
            client_authentication_mode: value.client_authentication_mode.map(Into::into),
        }
    }
}

impl RefreshTokenDataWire {
    fn try_into_domain(self) -> Result<RefreshTokenData, GrantArtifactRepositoryError> {
        Ok(RefreshTokenData {
            resources: self.resources,
            scope: self.scope,
            user_oid: UserOid::from_uuid(parse_uuid(&self.user_oid, "oauth_grant.codec.user_oid")?),
            session_oid: self.session_oid.map(SessionOid::from_uuid),
            protected_session_id: self.protected_session_id,
            auth_time: self.auth_time,
            acr: parse_acr(self.acr)?,
            amr: self.amr,
            acr_values: parse_acr_list(self.acr_values)?,
            rotated_from: self
                .rotated_from
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.rotated_from"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            authorization_code_oid: self
                .authorization_code_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.authorization_code_oid"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            device_authorization_oid: self
                .device_authorization_oid
                .as_deref()
                .map(|raw| parse_uuid(raw, "oauth_grant.codec.device_authorization_oid"))
                .transpose()?
                .map(ClientAuthorizationOid::from_uuid),
            client_authentication_mode: self.client_authentication_mode.map(Into::into),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistrationAccessTokenDataWire {
    token: String,
}

impl From<&RegistrationAccessTokenData> for RegistrationAccessTokenDataWire {
    fn from(value: &RegistrationAccessTokenData) -> Self {
        Self {
            token: value.token.clone(),
        }
    }
}

impl From<RegistrationAccessTokenDataWire> for RegistrationAccessTokenData {
    fn from(value: RegistrationAccessTokenDataWire) -> Self {
        Self { token: value.token }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceAuthorizationApprovalWire {
    user_oid: String,
    approved_scope: String,
    #[serde(default)]
    auth_time: Option<i64>,
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    device_authorization_oid: Uuid,
}

impl From<&DeviceAuthorizationApproval> for DeviceAuthorizationApprovalWire {
    fn from(value: &DeviceAuthorizationApproval) -> Self {
        Self {
            user_oid: value.user_oid.as_uuid().to_string(),
            approved_scope: value.approved_scope.clone(),
            auth_time: value.auth_time,
            acr: value.acr.map(|acr| acr.as_str().to_owned()),
            amr: value.amr.clone(),
            device_authorization_oid: value.device_authorization_oid.as_uuid(),
        }
    }
}

impl DeviceAuthorizationApprovalWire {
    fn try_into_domain(self) -> Result<DeviceAuthorizationApproval, GrantArtifactRepositoryError> {
        Ok(DeviceAuthorizationApproval {
            user_oid: UserOid::from_uuid(parse_uuid(&self.user_oid, "oauth_grant.codec.user_oid")?),
            approved_scope: self.approved_scope,
            auth_time: self.auth_time,
            acr: parse_acr(self.acr)?,
            amr: self.amr,
            device_authorization_oid: ClientAuthorizationOid::from_uuid(
                self.device_authorization_oid,
            ),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceAuthorizationRequestDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    scope: String,
    device_code_digest: String,
    #[serde(default)]
    claimed_login_oid: Option<Uuid>,
    user_code: String,
    user_code_display: String,
    interval_seconds: i64,
    #[serde(default)]
    slow_down_seconds: i64,
    #[serde(default)]
    last_polled_at: Option<Timestamp>,
    status: DeviceRequestStatusWire,
    #[serde(default)]
    approval: Option<DeviceAuthorizationApprovalWire>,
    #[serde(default)]
    denied_by_user_oid: Option<Uuid>,
    #[serde(default)]
    decided_at: Option<Timestamp>,
    #[serde(default)]
    device_authorization_oid: Option<Uuid>,
    #[serde(default)]
    client_authentication_mode: Option<ClientAuthenticationModeWire>,
}

impl From<&DeviceAuthorizationRequestData> for DeviceAuthorizationRequestDataWire {
    fn from(value: &DeviceAuthorizationRequestData) -> Self {
        Self {
            resources: value.resources.clone(),
            scope: value.scope.clone(),
            device_code_digest: value.device_code_digest.clone(),
            claimed_login_oid: value.claimed_login_oid.map(|oid| oid.as_uuid()),
            user_code: value.user_code.clone(),
            user_code_display: value.user_code_display.clone(),
            interval_seconds: value.interval_seconds,
            slow_down_seconds: value.slow_down_seconds,
            last_polled_at: value.last_polled_at,
            status: value.status.into(),
            approval: value.approval.as_ref().map(Into::into),
            denied_by_user_oid: value.denied_by_user_oid.map(|oid| oid.as_uuid()),
            decided_at: value.decided_at,
            device_authorization_oid: value.device_authorization_oid.map(|oid| oid.as_uuid()),
            client_authentication_mode: value.client_authentication_mode.map(Into::into),
        }
    }
}

impl DeviceAuthorizationRequestDataWire {
    fn try_into_domain(
        self,
    ) -> Result<DeviceAuthorizationRequestData, GrantArtifactRepositoryError> {
        Ok(DeviceAuthorizationRequestData {
            resources: self.resources,
            scope: self.scope,
            device_code_digest: self.device_code_digest,
            claimed_login_oid: self.claimed_login_oid.map(LoginOid::from_uuid),
            user_code: self.user_code,
            user_code_display: self.user_code_display,
            interval_seconds: self.interval_seconds,
            slow_down_seconds: self.slow_down_seconds,
            last_polled_at: self.last_polled_at,
            status: self.status.into(),
            approval: self
                .approval
                .map(DeviceAuthorizationApprovalWire::try_into_domain)
                .transpose()?,
            denied_by_user_oid: self.denied_by_user_oid.map(UserOid::from_uuid),
            decided_at: self.decided_at,
            device_authorization_oid: self
                .device_authorization_oid
                .map(ClientAuthorizationOid::from_uuid),
            client_authentication_mode: self.client_authentication_mode.map(Into::into),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceAuthorizationDataWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resources: Vec<String>,
    scope: String,
    user_oid: String,
    #[serde(default)]
    auth_time: Option<i64>,
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    amr: Vec<String>,
    request_oid: Uuid,
    approved_at: Timestamp,
}

impl From<&DeviceAuthorizationData> for DeviceAuthorizationDataWire {
    fn from(value: &DeviceAuthorizationData) -> Self {
        Self {
            resources: value.resources.clone(),
            scope: value.scope.clone(),
            user_oid: value.user_oid.as_uuid().to_string(),
            auth_time: value.auth_time,
            acr: value.acr.map(|acr| acr.as_str().to_owned()),
            amr: value.amr.clone(),
            request_oid: value.request_oid.as_uuid(),
            approved_at: value.approved_at,
        }
    }
}

impl DeviceAuthorizationDataWire {
    fn try_into_domain(self) -> Result<DeviceAuthorizationData, GrantArtifactRepositoryError> {
        Ok(DeviceAuthorizationData {
            resources: self.resources,
            scope: self.scope,
            user_oid: UserOid::from_uuid(parse_uuid(&self.user_oid, "oauth_grant.codec.user_oid")?),
            auth_time: self.auth_time,
            acr: parse_acr(self.acr)?,
            amr: self.amr,
            request_oid: ClientAuthorizationOid::from_uuid(self.request_oid),
            approved_at: self.approved_at,
        })
    }
}

pub(super) fn parse_pushed_authorization_request(
    data: Value,
) -> Result<PushedAuthorizationRequestData, GrantArtifactRepositoryError> {
    from_value::<PushedAuthorizationRequestDataWire>(data)
        .map(Into::into)
        .map_err(query_error(
            "oauth_grant.consume_pushed_authorization_request",
        ))
}

pub(super) fn parse_stored_authorization_request(
    data: Value,
) -> Result<StoredAuthorizationRequest, GrantArtifactRepositoryError> {
    if let Ok(wrapped) = from_value::<StoredAuthorizationRequestWire>(data.clone()) {
        return wrapped.try_into_domain();
    }
    if let Ok(unwrapped) = from_value::<AuthorizationRequestDataWire>(data) {
        return Ok(StoredAuthorizationRequest {
            request: unwrapped.try_into_domain()?,
            interaction: AuthorizationInteractionState::default(),
        });
    }
    Err(query_failed(
        "oauth_grant.parse_stored_authorization_request",
        DbErr::Type("invalid authorization_request payload".into()),
    ))
}

pub(super) fn serialize_stored_authorization_request(
    value: &StoredAuthorizationRequest,
) -> Result<Value, GrantArtifactRepositoryError> {
    let wire = StoredAuthorizationRequestWire::try_from_domain(value)?;
    to_value(wire).map_err(query_error(
        "oauth_grant.serialize_stored_authorization_request",
    ))
}

pub(super) fn parse_device_request(
    data: Value,
) -> Result<DeviceAuthorizationRequestData, GrantArtifactRepositoryError> {
    from_value::<DeviceAuthorizationRequestDataWire>(data)
        .map_err(query_error("oauth_grant.parse_device_request"))?
        .try_into_domain()
}

pub(super) fn serialize_device_request(
    value: &DeviceAuthorizationRequestData,
) -> Result<Value, GrantArtifactRepositoryError> {
    to_value(DeviceAuthorizationRequestDataWire::from(value))
        .map_err(query_error("oauth_grant.serialize_device_request"))
}

pub(super) fn serialize_device_authorization(
    value: &DeviceAuthorizationData,
) -> Result<Value, GrantArtifactRepositoryError> {
    to_value(DeviceAuthorizationDataWire::from(value))
        .map_err(query_error("oauth_grant.serialize_device_authorization"))
}

/// The withdrawal marker is not part of the typed request document. Rewriting
/// a request after a poll/claim/decision must carry it forward.
pub(super) fn request_data_with_markers(
    original: &Value,
    request: &DeviceAuthorizationRequestData,
) -> Result<Value, GrantArtifactRepositoryError> {
    let mut updated = serialize_device_request(request)?;
    if let (Some(marker), Some(object)) = (original.get(WITHDRAWN_MARKER), updated.as_object_mut())
    {
        object.insert(WITHDRAWN_MARKER.to_owned(), marker.clone());
    }
    Ok(updated)
}

pub(super) fn serialize_data(
    data: &ClientAuthorizationData,
) -> Result<Value, GrantArtifactRepositoryError> {
    match data {
        ClientAuthorizationData::PushedAuthorizationRequest(value) => {
            to_value(PushedAuthorizationRequestDataWire::from(value))
                .map_err(query_error("oauth_grant.serialize_data"))
        }
        ClientAuthorizationData::AuthorizationRequest(value) => {
            serialize_stored_authorization_request(value)
        }
        ClientAuthorizationData::AuthorizationCode(value) => {
            to_value(AuthorizationCodeDataWire::from(value))
                .map_err(query_error("oauth_grant.serialize_data"))
        }
        ClientAuthorizationData::AccessToken(value) => to_value(AccessTokenDataWire::from(value))
            .map_err(query_error("oauth_grant.serialize_data")),
        ClientAuthorizationData::RefreshToken(value) => to_value(RefreshTokenDataWire::from(value))
            .map_err(query_error("oauth_grant.serialize_data")),
        ClientAuthorizationData::RegistrationAccessToken(value) => {
            to_value(RegistrationAccessTokenDataWire::from(value))
                .map_err(query_error("oauth_grant.serialize_data"))
        }
        ClientAuthorizationData::DeviceAuthorizationRequest(value) => {
            serialize_device_request(value)
        }
        ClientAuthorizationData::DeviceAuthorization(value) => {
            serialize_device_authorization(value)
        }
    }
}

fn parse_data(
    type_: &ClientAuthorizationType,
    data: Value,
) -> Result<ClientAuthorizationData, GrantArtifactRepositoryError> {
    match type_ {
        ClientAuthorizationType::PushedAuthorizationRequest => {
            from_value::<PushedAuthorizationRequestDataWire>(data)
                .map(|wire| ClientAuthorizationData::PushedAuthorizationRequest(wire.into()))
                .map_err(query_error("oauth_grant.parse_data"))
        }
        ClientAuthorizationType::AuthorizationRequest => parse_stored_authorization_request(data)
            .map(ClientAuthorizationData::AuthorizationRequest),
        ClientAuthorizationType::AuthorizationCode => from_value::<AuthorizationCodeDataWire>(data)
            .map_err(query_error("oauth_grant.parse_data"))?
            .try_into_domain()
            .map(ClientAuthorizationData::AuthorizationCode),
        ClientAuthorizationType::AccessToken => from_value::<AccessTokenDataWire>(data)
            .map_err(query_error("oauth_grant.parse_data"))?
            .try_into_domain()
            .map(ClientAuthorizationData::AccessToken),
        ClientAuthorizationType::RefreshToken => from_value::<RefreshTokenDataWire>(data)
            .map_err(query_error("oauth_grant.parse_data"))?
            .try_into_domain()
            .map(ClientAuthorizationData::RefreshToken),
        ClientAuthorizationType::RegistrationAccessToken => {
            from_value::<RegistrationAccessTokenDataWire>(data)
                .map(|wire| ClientAuthorizationData::RegistrationAccessToken(wire.into()))
                .map_err(query_error("oauth_grant.parse_data"))
        }
        ClientAuthorizationType::DeviceAuthorizationRequest => {
            parse_device_request(data).map(ClientAuthorizationData::DeviceAuthorizationRequest)
        }
        ClientAuthorizationType::DeviceAuthorization => {
            from_value::<DeviceAuthorizationDataWire>(data)
                .map_err(query_error("oauth_grant.parse_data"))?
                .try_into_domain()
                .map(ClientAuthorizationData::DeviceAuthorization)
        }
    }
}

pub(super) fn to_domain(
    model: client_authorization::Model,
    client_oid: ClientOid,
) -> Result<ClientAuthorization, GrantArtifactRepositoryError> {
    let type_ = model
        .r#type
        .parse::<ClientAuthorizationType>()
        .map_err(|_| {
            query_failed(
                "oauth_grant.to_domain",
                DbErr::Type("invalid client_authorization.type".into()),
            )
        })?;
    let data = parse_data(&type_, model.data)?;

    Ok(ClientAuthorization {
        oid: ClientAuthorizationOid::from_uuid(model.oid),
        client_oid,
        type_,
        data,
        expires_at: model.expires_at.instant(),
        completed_at: model.completed_at.map(|value| value.instant()),
        revoked_at: model.revoked_at.map(|value| value.instant()),
        created_at: model.created_at.instant(),
        updated_at: model.updated_at.map(|value| value.instant()),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use identity_domain::{
        authentication::{AuthenticationContextClass, LoginOid, SessionOid},
        client::ClientOid,
        oauth_grant::{
            AccessTokenData, AccessTokenPrincipal, AuthorizationCodeData,
            AuthorizationInteractionState, AuthorizationRequestData, AuthorizationRequestParams,
            ClaimRequestMap, ClaimRequestSpec, ClaimValue, ClaimsRequest, ClientAuthenticationMode,
            ClientAuthorizationData, ClientAuthorizationOid, ClientAuthorizationType,
            CodeChallengeMethod, ConsentState, DeviceAuthorizationApproval,
            DeviceAuthorizationData, DeviceAuthorizationRequestData, DeviceRequestStatus,
            PromptValue, PushedAuthorizationRequestData, RefreshTokenData,
            RegistrationAccessTokenData, ResponseMode, ResponseType, SelectionSource,
            StoredAuthorizationRequest,
        },
        user::UserOid,
    };
    use jiff::Timestamp;
    use serde_json::{Value, json};
    use uuid::Uuid;

    use super::{
        parse_data, parse_device_request, parse_stored_authorization_request,
        request_data_with_markers, serialize_data,
    };

    fn sample_claims() -> ClaimsRequest {
        ClaimsRequest {
            id_token: Some(ClaimRequestMap::new(BTreeMap::from([(
                "email".to_owned(),
                ClaimRequestSpec {
                    essential: true,
                    value: Some(ClaimValue::String("alice@example.com".to_owned())),
                    values: None,
                    extra: BTreeMap::new(),
                },
            )]))),
            userinfo: Some(ClaimRequestMap::new(BTreeMap::from([(
                "name".to_owned(),
                ClaimRequestSpec::bare(),
            )]))),
        }
    }

    #[test]
    fn all_eight_artifact_types_round_trip_through_jsonb() {
        let client_oid = ClientOid::generate();
        let user_oid = UserOid::generate();
        let session_oid = SessionOid::generate();
        let code_oid = ClientAuthorizationOid::generate();
        let refresh_oid = ClientAuthorizationOid::generate();
        let device_auth_oid = ClientAuthorizationOid::generate();
        let request_oid = ClientAuthorizationOid::generate();
        let login_oid = LoginOid::generate();
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        let mut prompt = HashSet::new();
        prompt.insert(PromptValue::Consent);
        prompt.insert(PromptValue::Login);

        let samples = vec![
            ClientAuthorizationData::PushedAuthorizationRequest(PushedAuthorizationRequestData {
                request_uri_digest: "digest-par".to_owned(),
                parameters: AuthorizationRequestParams {
                    resources: vec!["urn:orders".to_owned()],
                    client_id: client_oid.encode(),
                    response_type: "code".to_owned(),
                    response_mode: None,
                    redirect_uri: "https://client.example/cb".to_owned(),
                    scope: "openid".to_owned(),
                    state: "state-1".to_owned(),
                    nonce: Some("nonce-1".to_owned()),
                    display: None,
                    prompt: Some("consent".to_owned()),
                    max_age: Some("300".to_owned()),
                    ui_locales: None,
                    claims_locales: None,
                    id_token_hint: None,
                    login_hint: None,
                    acr_values: None,
                    claims: None,
                    request: None,
                    request_uri: None,
                    code_challenge: None,
                    code_challenge_method: None,
                },
            }),
            ClientAuthorizationData::AuthorizationRequest(StoredAuthorizationRequest {
                request: AuthorizationRequestData {
                    resources: vec!["urn:orders".to_owned()],
                    response_type: ResponseType::Code,
                    response_mode: Some(ResponseMode::Query),
                    client_id: client_oid,
                    redirect_uri: "https://client.example/cb".to_owned(),
                    redirect_uri_was_supplied: true,
                    scope: "openid profile".to_owned(),
                    state: "state-2".to_owned(),
                    nonce: Some("nonce-2".to_owned()),
                    prompt: Some(prompt),
                    max_age: Some(600),
                    login_hint: Some("alice@example.com".to_owned()),
                    code_challenge: Some("chal".to_owned()),
                    code_challenge_method: Some(CodeChallengeMethod::S256),
                    acr_values: Some(vec![AuthenticationContextClass::MultiFactor]),
                    claims: Some(sample_claims()),
                    ui_locales: Some(vec!["en".to_owned()]),
                },
                interaction: AuthorizationInteractionState {
                    selected_session_oid: Some(session_oid),
                    selected_protected_session_id: Some("psid-1".to_owned()),
                    selected_user_oid: Some(user_oid),
                    selection_source: Some(SelectionSource::FreshLogin),
                    consent_state: ConsentState::Approved,
                    consent_decided_at: Some(now.to_string()),
                },
            }),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: vec!["urn:orders".to_owned()],
                scope: "openid".to_owned(),
                nonce: Some("nonce-3".to_owned()),
                code_challenge: Some("chal".to_owned()),
                code_challenge_method: Some(CodeChallengeMethod::S256),
                user_oid,
                session_oid,
                protected_session_id: Some("psid-2".to_owned()),
                acr: Some(AuthenticationContextClass::MultiFactor),
                amr: vec!["pwd".to_owned(), "otp".to_owned()],
                acr_values: vec![AuthenticationContextClass::MultiFactor],
                redirect_uri: "https://client.example/cb".to_owned(),
                redirect_uri_was_supplied: false,
                auth_time: Some(1_700_000_000),
                claims: Some(sample_claims()),
            }),
            ClientAuthorizationData::AccessToken(AccessTokenData {
                resources: vec!["urn:orders".to_owned()],
                scope: "openid orders.read".to_owned(),
                user_oid: Some(user_oid),
                principal: AccessTokenPrincipal::User,
                session_oid: Some(session_oid),
                protected_session_id: None,
                authorization_code_oid: Some(code_oid),
                refresh_token_oid: Some(refresh_oid),
                device_authorization_oid: Some(device_auth_oid),
                client_authentication_mode: Some(ClientAuthenticationMode::Confidential),
                claims: Some(sample_claims()),
                auth_time: None,
                acr: None,
                amr: Vec::new(),
            }),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                resources: vec!["urn:orders".to_owned()],
                scope: "openid offline_access".to_owned(),
                user_oid,
                session_oid: Some(session_oid),
                protected_session_id: None,
                auth_time: Some(1_700_000_000),
                acr: Some(AuthenticationContextClass::SingleFactor),
                amr: vec!["pwd".to_owned()],
                acr_values: vec![AuthenticationContextClass::SingleFactor],
                rotated_from: Some(refresh_oid),
                authorization_code_oid: Some(code_oid),
                device_authorization_oid: None,
                client_authentication_mode: Some(ClientAuthenticationMode::Public),
            }),
            ClientAuthorizationData::RegistrationAccessToken(RegistrationAccessTokenData {
                token: "reg-digest".to_owned(),
            }),
            ClientAuthorizationData::DeviceAuthorizationRequest(DeviceAuthorizationRequestData {
                resources: vec!["urn:orders".to_owned()],
                scope: "openid offline_access".to_owned(),
                device_code_digest: "dev-digest".to_owned(),
                claimed_login_oid: Some(login_oid),
                user_code: "WDJBMJHT".to_owned(),
                user_code_display: "WDJB-MJHT".to_owned(),
                interval_seconds: 5,
                slow_down_seconds: 5,
                last_polled_at: Some(now),
                status: DeviceRequestStatus::Approved,
                approval: Some(DeviceAuthorizationApproval {
                    user_oid,
                    approved_scope: "openid".to_owned(),
                    auth_time: Some(1_700_000_000),
                    acr: Some(AuthenticationContextClass::SingleFactor),
                    amr: vec!["pwd".to_owned()],
                    device_authorization_oid: device_auth_oid,
                }),
                denied_by_user_oid: None,
                decided_at: Some(now),
                device_authorization_oid: Some(device_auth_oid),
                client_authentication_mode: Some(ClientAuthenticationMode::Confidential),
            }),
            ClientAuthorizationData::DeviceAuthorization(DeviceAuthorizationData {
                resources: vec!["urn:orders".to_owned()],
                scope: "openid".to_owned(),
                user_oid,
                auth_time: Some(1_700_000_000),
                acr: Some(AuthenticationContextClass::SingleFactor),
                amr: vec!["pwd".to_owned()],
                request_oid,
                approved_at: now,
            }),
        ];

        for item in samples {
            let type_ = item.authorization_type();
            let json = serialize_data(&item).unwrap();
            let decoded = parse_data(&type_, json).unwrap();
            assert_eq!(decoded, item);
        }
    }

    #[test]
    fn legacy_unwrapped_authorization_request_and_defaults_decode() {
        let client_uuid = Uuid::new_v4();
        let legacy = json!({
            "response_type": "code",
            "client_id": client_uuid.to_string(),
            "redirect_uri": "https://client.example/cb",
            "scope": "openid",
            "state": "s1",
            "prompt": "login consent",
            "claims": r#"{"id_token":null,"userinfo":{"name":{"essential":true}}}"#
        });
        let stored = parse_stored_authorization_request(legacy).unwrap();
        assert_eq!(stored.request.client_id, ClientOid::from_uuid(client_uuid));
        assert!(stored.request.redirect_uri_was_supplied);
        assert_eq!(stored.interaction, AuthorizationInteractionState::default());
        assert_eq!(
            stored
                .request
                .claims
                .as_ref()
                .and_then(|c| c.userinfo.as_ref())
                .map(|m| m.claims().contains_key("name")),
            Some(true)
        );
    }

    #[test]
    fn legacy_access_token_without_principal_defaults_to_user() {
        let user_uuid = Uuid::new_v4();
        let legacy = json!({
            "scope": "openid",
            "user_oid": user_uuid.to_string()
        });
        let ClientAuthorizationData::AccessToken(decoded) =
            parse_data(&ClientAuthorizationType::AccessToken, legacy).unwrap()
        else {
            panic!("expected access token");
        };
        assert_eq!(decoded.principal, AccessTokenPrincipal::User);
        assert_eq!(decoded.user_oid, Some(UserOid::from_uuid(user_uuid)));
    }

    #[test]
    fn minimal_device_request_and_out_of_band_markers_are_tolerated_and_preserved() {
        let raw = json!({
            "scope": "openid",
            "device_code_digest": "digest",
            "user_code": "ABCD1234",
            "user_code_display": "ABCD-1234",
            "interval_seconds": 5,
            "status": "pending",
            "_authority_withdrawn": true,
            "replay_detected": true,
            "grant_revoked": true
        });
        let parsed = parse_device_request(raw.clone()).unwrap();
        assert_eq!(parsed.status, DeviceRequestStatus::Pending);
        assert_eq!(parsed.slow_down_seconds, 0);

        let rewritten: Value = request_data_with_markers(&raw, &parsed).unwrap();
        assert_eq!(rewritten["_authority_withdrawn"], json!(true));
    }
}
