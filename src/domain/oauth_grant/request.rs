use std::{collections::HashSet, error::Error, fmt, str::FromStr};

use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use url::Url;

use super::claims::ClaimsRequest;
use crate::{
    authentication::AuthenticationContextClass,
    client::{ClientOid, GrantType},
    openid_connect::ScopeSet,
};

#[derive(Debug, Clone, PartialEq, Eq, Display, AsRefStr)]
pub enum ResponseType {
    #[strum(serialize = "code")]
    Code,
    #[strum(serialize = "id_token")]
    IdToken,
    #[strum(serialize = "id_token token")]
    TokenIdToken,
    #[strum(serialize = "code id_token")]
    CodeIdToken,
    #[strum(serialize = "code token")]
    CodeToken,
    #[strum(serialize = "code id_token token")]
    CodeTokenIdToken,
}

impl ResponseType {
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    #[must_use]
    pub fn is_implicit(&self) -> bool {
        matches!(self, Self::IdToken | Self::TokenIdToken)
    }

    #[must_use]
    pub fn uses_front_channel_response(&self) -> bool {
        !matches!(self, Self::Code)
    }

    #[must_use]
    pub fn includes_code(&self) -> bool {
        matches!(
            self,
            Self::Code | Self::CodeIdToken | Self::CodeToken | Self::CodeTokenIdToken
        )
    }

    #[must_use]
    pub fn includes_id_token(&self) -> bool {
        matches!(
            self,
            Self::IdToken | Self::TokenIdToken | Self::CodeIdToken | Self::CodeTokenIdToken
        )
    }

    #[must_use]
    pub fn includes_access_token(&self) -> bool {
        matches!(
            self,
            Self::TokenIdToken | Self::CodeToken | Self::CodeTokenIdToken
        )
    }

    /// Grant types a client must be allowed to use for this response type.
    ///
    /// The code flow uses `authorization_code`; response types that deliver
    /// tokens from the authorization endpoint use `implicit`; hybrid
    /// combinations use both, because they issue an authorization code and
    /// front-channel tokens in the same response (OIDC Core §3.3).
    #[must_use]
    pub const fn required_grants(&self) -> &'static [GrantType] {
        match self {
            Self::Code => &[GrantType::AuthorizationCode],
            Self::IdToken | Self::TokenIdToken => &[GrantType::Implicit],
            Self::CodeIdToken | Self::CodeToken | Self::CodeTokenIdToken => {
                &[GrantType::AuthorizationCode, GrantType::Implicit]
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResponseTypeError;

impl fmt::Display for ParseResponseTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid response type")
    }
}

impl Error for ParseResponseTypeError {}

impl FromStr for ResponseType {
    type Err = ParseResponseTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "code" => Self::Code,
            "id_token" => Self::IdToken,
            "id_token token" | "token id_token" => Self::TokenIdToken,
            "code id_token" | "id_token code" => Self::CodeIdToken,
            "code token" | "token code" => Self::CodeToken,
            "code id_token token"
            | "code token id_token"
            | "id_token code token"
            | "id_token token code"
            | "token code id_token"
            | "token id_token code" => Self::CodeTokenIdToken,
            _ => return Err(ParseResponseTypeError),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum ResponseMode {
    Query,
    Fragment,
    FormPost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseResponseModeError;

impl fmt::Display for ParseResponseModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid response mode")
    }
}

impl Error for ParseResponseModeError {}

impl FromStr for ResponseMode {
    type Err = ParseResponseModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or(ParseResponseModeError)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum PromptValue {
    None,
    Login,
    Consent,
    SelectAccount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsePromptValueError;

impl fmt::Display for ParsePromptValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid prompt value")
    }
}

impl Error for ParsePromptValueError {}

impl FromStr for PromptValue {
    type Err = ParsePromptValueError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or(ParsePromptValueError)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum Display {
    Page,
    Popup,
    Touch,
    Wap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseDisplayError;

impl fmt::Display for ParseDisplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid display value")
    }
}

impl Error for ParseDisplayError {}

impl FromStr for Display {
    type Err = ParseDisplayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or(ParseDisplayError)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, AsRefStr, EnumIter)]
pub enum CodeChallengeMethod {
    #[strum(serialize = "S256")]
    S256,
    #[strum(serialize = "plain")]
    Plain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseCodeChallengeMethodError;

impl fmt::Display for ParseCodeChallengeMethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid code challenge method")
    }
}

impl Error for ParseCodeChallengeMethodError {}

impl FromStr for CodeChallengeMethod {
    type Err = ParseCodeChallengeMethodError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or(ParseCodeChallengeMethodError)
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationRequest {
    pub response_type: ResponseType,
    pub response_mode: Option<ResponseMode>,
    pub client_id: ClientOid,
    pub redirect_uri: Url,
    pub redirect_uri_raw: String,
    pub redirect_uri_was_supplied: bool,
    pub scope: ScopeSet,
    pub resources: Vec<String>,
    pub state: String,
    pub nonce: Option<String>,
    pub display: Option<Display>,
    pub prompt: Option<HashSet<PromptValue>>,
    pub max_age: Option<i32>,
    pub ui_locales: Option<Vec<String>>,
    pub claims_locales: Option<Vec<String>>,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub acr_values: Option<Vec<AuthenticationContextClass>>,
    pub claims: Option<ClaimsRequest>,
    pub request_uri: Option<Url>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequestData {
    pub response_type: ResponseType,
    pub response_mode: Option<ResponseMode>,
    pub client_id: ClientOid,
    pub redirect_uri: String,
    pub redirect_uri_was_supplied: bool,
    pub scope: String,
    pub resources: Vec<String>,
    pub state: String,
    pub nonce: Option<String>,
    pub prompt: Option<HashSet<PromptValue>>,
    pub max_age: Option<i32>,
    pub login_hint: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<CodeChallengeMethod>,
    pub acr_values: Option<Vec<AuthenticationContextClass>>,
    pub claims: Option<ClaimsRequest>,
    pub ui_locales: Option<Vec<String>>,
}

impl From<&AuthorizationRequest> for AuthorizationRequestData {
    fn from(value: &AuthorizationRequest) -> Self {
        Self {
            response_type: value.response_type.clone(),
            response_mode: value.response_mode,
            client_id: value.client_id,
            redirect_uri: value.redirect_uri_raw.clone(),
            redirect_uri_was_supplied: value.redirect_uri_was_supplied,
            scope: value.scope.to_scope_string(),
            resources: value.resources.clone(),
            state: value.state.clone(),
            nonce: value.nonce.clone(),
            prompt: value.prompt.clone(),
            max_age: value.max_age,
            login_hint: value.login_hint.clone(),
            code_challenge: value.code_challenge.clone(),
            code_challenge_method: value.code_challenge_method,
            acr_values: value.acr_values.clone(),
            claims: value.claims.clone(),
            ui_locales: value.ui_locales.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthorizationRequestParams {
    pub response_type: String,
    pub response_mode: Option<String>,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub resources: Vec<String>,
    pub state: String,
    pub nonce: Option<String>,
    pub display: Option<String>,
    pub prompt: Option<String>,
    pub max_age: Option<String>,
    pub ui_locales: Option<String>,
    pub claims_locales: Option<String>,
    pub id_token_hint: Option<String>,
    pub login_hint: Option<String>,
    pub acr_values: Option<String>,
    pub claims: Option<String>,
    pub request: Option<String>,
    pub request_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use url::Url;

    use super::{
        AuthorizationRequest, AuthorizationRequestData, PromptValue, ResponseMode, ResponseType,
    };
    use crate::{client::ClientOid, openid_connect::ScopeSet};

    #[test]
    fn parse_response_type_code() {
        let rt = ResponseType::from_str("code").unwrap();
        assert_eq!(rt, ResponseType::Code);
        assert!(!rt.is_implicit());
    }

    #[test]
    fn implicit_response_types_report_is_implicit() {
        assert!(ResponseType::IdToken.is_implicit());
        assert!(ResponseType::TokenIdToken.is_implicit());
    }

    #[test]
    fn parse_implicit_response_type_with_access_token() {
        assert_eq!(
            ResponseType::from_str("id_token token").unwrap(),
            ResponseType::TokenIdToken
        );
        assert_eq!(
            ResponseType::from_str("token id_token").unwrap(),
            ResponseType::TokenIdToken
        );
        assert_eq!(ResponseType::TokenIdToken.to_string(), "id_token token");
    }

    #[test]
    fn parse_hybrid_response_types() {
        assert_eq!(
            ResponseType::from_str("code id_token").unwrap(),
            ResponseType::CodeIdToken
        );
        assert_eq!(
            ResponseType::from_str("id_token code").unwrap(),
            ResponseType::CodeIdToken
        );
        assert_eq!(
            ResponseType::from_str("code token").unwrap(),
            ResponseType::CodeToken
        );
        assert_eq!(
            ResponseType::from_str("code id_token token").unwrap(),
            ResponseType::CodeTokenIdToken
        );
        assert_eq!(
            ResponseType::from_str("token id_token code").unwrap(),
            ResponseType::CodeTokenIdToken
        );
        assert_eq!(
            ResponseType::CodeTokenIdToken.to_string(),
            "code id_token token"
        );
    }

    #[test]
    fn hybrid_response_types_use_front_channel_response() {
        assert!(!ResponseType::Code.uses_front_channel_response());
        assert!(ResponseType::IdToken.uses_front_channel_response());
        assert!(ResponseType::TokenIdToken.uses_front_channel_response());
        assert!(ResponseType::CodeIdToken.uses_front_channel_response());
        assert!(ResponseType::CodeToken.uses_front_channel_response());
        assert!(ResponseType::CodeTokenIdToken.uses_front_channel_response());
    }

    #[test]
    fn parse_response_mode_values() {
        assert_eq!(
            ResponseMode::from_str("query").unwrap(),
            ResponseMode::Query
        );
        assert_eq!(
            ResponseMode::from_str("fragment").unwrap(),
            ResponseMode::Fragment
        );
        assert_eq!(
            ResponseMode::from_str("form_post").unwrap(),
            ResponseMode::FormPost
        );
        assert!("web_message".parse::<ResponseMode>().is_err());
    }

    #[test]
    fn authorization_request_data_preserves_prompt_values() {
        let request = AuthorizationRequest {
            resources: Vec::new(),
            response_type: ResponseType::Code,
            response_mode: None,
            client_id: ClientOid::generate(),
            redirect_uri: Url::parse("https://client.example.com/callback").unwrap(),
            redirect_uri_raw: "https://client.example.com/callback".to_owned(),
            redirect_uri_was_supplied: true,
            scope: ScopeSet::parse("openid email").unwrap(),
            state: "abc123".to_string(),
            nonce: Some("nonce123".to_string()),
            display: None,
            prompt: Some(
                [PromptValue::Consent, PromptValue::Login]
                    .into_iter()
                    .collect(),
            ),
            max_age: None,
            ui_locales: None,
            claims_locales: None,
            id_token_hint: None,
            login_hint: None,
            acr_values: None,
            claims: None,
            request_uri: None,
            code_challenge: None,
            code_challenge_method: None,
        };

        let data = AuthorizationRequestData::from(&request);

        assert!(
            data.prompt
                .as_ref()
                .unwrap()
                .contains(&PromptValue::Consent)
        );
        assert!(data.prompt.as_ref().unwrap().contains(&PromptValue::Login));
    }
}
