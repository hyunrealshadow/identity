use std::{
    error::Error,
    fmt,
    fmt::{Display as FmtDisplay, Formatter, Result as FmtResult},
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use url::{Host, Url};
use uuid::Uuid;

use super::credential::ClientCredentialType;
use crate::{
    authentication::AuthenticationContextClass,
    authorization::LocalizedText,
    global_id::{GlobalId, kind},
    key::{JwaEncryptionAlgorithm, JweContentEncryption, JwsAlgorithm},
    oauth_grant::ResponseType,
    protocol::{
        provider::{SubjectType, TokenEndpointAuthMethod},
        scope,
    },
};

pub type ClientOid = GlobalId<kind::Client>;

pub const MAX_CLIENT_NAME_LENGTH: usize = 256;
pub const MAX_CLIENT_DESCRIPTION_LENGTH: usize = 1_024;
pub const MAX_REDIRECT_URIS: usize = 20;
pub const MAX_URI_LENGTH: usize = 2_048;
pub const MAX_QUERY_FILTER_LENGTH: usize = 255;
pub const MIN_SECRET_LIFETIME_DAYS: u32 = 1;
pub const MAX_SECRET_LIFETIME_DAYS: u32 = 3_650;
pub const MIN_PUBLIC_KEY_LIFETIME_DAYS: i64 = 1;
pub const MAX_PUBLIC_KEY_LIFETIME_DAYS: i64 = 3_650;
/// Upper bound for a pasted PEM key, certificate or JWK.
pub const MAX_PUBLIC_KEY_INPUT_LENGTH: usize = 16 * 1024;
pub const MAX_CONTACTS: usize = 10;
pub const MAX_CONTACT_LENGTH: usize = 320;
pub const MAX_REQUEST_URIS: usize = 20;
pub const MAX_DEFAULT_ACR_VALUES: usize = 5;
pub const MAX_ALGORITHMS: usize = 16;
/// Upper bound for `default_max_age`: one year, in seconds.
pub const MAX_DEFAULT_MAX_AGE_SECONDS: i32 = 31_536_000;

/// Grant types an administrator can configure here. Implicit flows remain
/// readable for existing registrations but cannot be newly selected.
pub const MANAGEABLE_GRANT_TYPES: [GrantType; 4] = [
    GrantType::AuthorizationCode,
    GrantType::RefreshToken,
    GrantType::ClientCredentials,
    GrantType::DeviceCode,
];

/// Token endpoint methods follow the client's live credentials instead of
/// being chosen directly: an active secret enables HTTP Basic and the request
/// body, an active public key or JWKS URI enables `private_key_jwt`, and the
/// public client flow switch adds `none`. The order is stable so equal inputs
/// persist identically.
#[must_use]
pub fn derived_auth_methods(
    has_secret: bool,
    has_public_key: bool,
    allow_public_client_flow: bool,
) -> Vec<TokenEndpointAuthMethod> {
    let mut methods = Vec::new();
    if has_secret {
        methods.push(TokenEndpointAuthMethod::ClientSecretBasic);
        methods.push(TokenEndpointAuthMethod::ClientSecretPost);
    }
    if has_public_key {
        methods.push(TokenEndpointAuthMethod::PrivateKeyJwt);
    }
    if allow_public_client_flow {
        methods.push(TokenEndpointAuthMethod::None);
    }
    methods
}

/// Usable credentials a client may hold at once, per kind. Rotation counts
/// after the replaced secret is revoked.
#[must_use]
pub const fn max_active_credentials(kind: &ClientCredentialType) -> usize {
    match kind {
        ClientCredentialType::ClientSecret | ClientCredentialType::ClientPublicKey => 5,
        ClientCredentialType::ClientJsonWebKeySet => 1,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientProtocol {
    OpenIdConnect,
    Other(String),
}

impl fmt::Display for ClientProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenIdConnect => f.write_str("openid_connect"),
            Self::Other(value) => f.write_str(value),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseClientProtocolError;

impl fmt::Display for ParseClientProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid client protocol")
    }
}

impl Error for ParseClientProtocolError {}

impl FromStr for ClientProtocol {
    type Err = ParseClientProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            Err(ParseClientProtocolError)
        } else {
            Ok(match s {
                "openid_connect" => Self::OpenIdConnect,
                other => Self::Other(other.to_string()),
            })
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub oid: ClientOid,
    pub protocol: ClientProtocol,
    /// Independent default display name.
    pub name: String,
    /// Optional translations of `name`; viewers choose the language.
    pub names: Vec<LocalizedText>,
    pub description: Option<String>,
    /// Optional translations of `description`.
    pub descriptions: Vec<LocalizedText>,
    pub built_in: bool,
    pub enabled: bool,
    /// `client.version`; shared with client scope assignment for optimistic locking.
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantType {
    AuthorizationCode,
    Implicit,
    RefreshToken,
    ClientCredentials,
    DeviceCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid grant type")]
pub struct ParseGrantTypeError;

impl GrantType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::Implicit => "implicit",
            Self::RefreshToken => "refresh_token",
            Self::ClientCredentials => "client_credentials",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
        }
    }
}

impl fmt::Display for GrantType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for GrantType {
    type Err = ParseGrantTypeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "authorization_code" => Ok(Self::AuthorizationCode),
            "implicit" => Ok(Self::Implicit),
            "refresh_token" => Ok(Self::RefreshToken),
            "client_credentials" => Ok(Self::ClientCredentials),
            "urn:ietf:params:oauth:grant-type:device_code" => Ok(Self::DeviceCode),
            _ => Err(ParseGrantTypeError),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientAssertionType {
    JwtBearer,
}

impl ClientAssertionType {
    pub const JWT_BEARER_VALUE: &'static str =
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JwtBearer => Self::JWT_BEARER_VALUE,
        }
    }
}

impl fmt::Display for ClientAssertionType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid OAuth client assertion type")]
pub struct ParseClientAssertionTypeError;

impl FromStr for ClientAssertionType {
    type Err = ParseClientAssertionTypeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            Self::JWT_BEARER_VALUE => Ok(Self::JwtBearer),
            _ => Err(ParseClientAssertionTypeError),
        }
    }
}

/// OAuth rules used for this client's authorization code exchanges.
/// OpenID Connect is an additional protocol layer, not a version of OAuth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OAuthProtocolVersion {
    #[default]
    V2_0,
    V2_1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid OAuth protocol version")]
pub struct ParseOAuthProtocolVersionError;

impl OAuthProtocolVersion {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V2_0 => "2.0",
            Self::V2_1 => "2.1",
        }
    }
}

impl fmt::Display for OAuthProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for OAuthProtocolVersion {
    type Err = ParseOAuthProtocolVersionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "2.0" => Ok(Self::V2_0),
            "2.1" => Ok(Self::V2_1),
            _ => Err(ParseOAuthProtocolVersionError),
        }
    }
}

/// How access tokens are presented to the client that receives them.
///
/// Both formats name the same server-side record and follow the same live
/// authorization; only what a resource server can read locally differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessTokenFormat {
    /// RFC 9068 JWT that a resource server can verify on its own.
    #[default]
    Jwt,
    /// A short protected reference that only this server can resolve. Its size
    /// does not depend on the signing algorithm.
    Opaque,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid access token format")]
pub struct ParseAccessTokenFormatError;

impl AccessTokenFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Opaque => "opaque",
        }
    }
}

impl FromStr for AccessTokenFormat {
    type Err = ParseAccessTokenFormatError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "jwt" => Ok(Self::Jwt),
            "opaque" => Ok(Self::Opaque),
            _ => Err(ParseAccessTokenFormatError),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenIdConnectClientSettings {
    pub require_pushed_authorization_requests: bool,
    pub skip_consent: bool,
    /// Enables unauthenticated public-client flows when `none` is registered.
    pub allow_public_client_flow: bool,
    /// Inherits the global OAuth version when omitted.
    pub oauth_version: Option<OAuthProtocolVersion>,
    /// Inherits the global access token format when omitted.
    pub access_token_format: Option<AccessTokenFormat>,
    /// Signing algorithms for JWT access tokens, in order of preference.
    /// Empty follows the client's ID Token signing algorithms.
    pub access_token_signed_response_algs: Vec<JwsAlgorithm>,
    /// Allows browser requests from the origins of this client's registered
    /// HTTP(S) redirect URIs at CORS-enabled OAuth endpoints.
    pub cors_enabled: bool,
    /// When enabled, the token endpoint includes the standard claims the granted
    /// scopes cover (`profile`/`email`/`phone`/`address`) in issued ID Tokens,
    /// matching the implicit-flow behaviour. Defaults to off (current behaviour).
    pub include_scoped_claims_in_id_token: bool,
    /// Includes standard user claims covered by the granted scopes in access
    /// tokens issued for a user. Machine tokens have no user claims.
    pub include_scoped_claims_in_access_token: bool,
}

/// Schemes a browser handles itself. No application can claim them, so they
/// never return a response to the client that registered them.
const RESERVED_REDIRECT_SCHEMES: [&str; 12] = [
    "about",
    "blob",
    "chrome",
    "data",
    "file",
    "filesystem",
    "ftp",
    "javascript",
    "vbscript",
    "view-source",
    "ws",
    "wss",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum OpenIdConnectClientPlatformType {
    Web,
    Native,
}

impl OpenIdConnectClientPlatformType {
    #[must_use]
    pub fn allows_redirect_uri_scheme(&self, uri: &Url) -> bool {
        match uri.scheme() {
            "https" => true,
            "http" => {
                uri.host_str() == Some("localhost")
                    || (*self == Self::Native
                        && matches!(
                            uri.host(),
                            Some(Host::Ipv4(Ipv4Addr::LOCALHOST))
                                | Some(Host::Ipv6(Ipv6Addr::LOCALHOST))
                        ))
            }
            scheme => *self == Self::Native && !RESERVED_REDIRECT_SCHEMES.contains(&scheme),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseOpenIdConnectClientPlatformKindError;

impl fmt::Display for ParseOpenIdConnectClientPlatformKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid openid connect client platform")
    }
}

impl Error for ParseOpenIdConnectClientPlatformKindError {}

impl FromStr for OpenIdConnectClientPlatformType {
    type Err = ParseOpenIdConnectClientPlatformKindError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == value)
            .ok_or(ParseOpenIdConnectClientPlatformKindError)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenIdConnectClientPlatform {
    pub platform: OpenIdConnectClientPlatformType,
    /// Preserve the registered spelling for OAuth's simple string comparison.
    pub redirect_uris: Vec<String>,
}

pub type ClientPlatform = OpenIdConnectClientPlatform;

/// Protocol configuration an administrator edits as one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientProtocolSettings {
    pub platforms: Vec<ClientPlatform>,
    pub post_logout_redirect_uris: Vec<String>,
    pub grant_types: Vec<GrantType>,
    /// Methods the client may use at the token endpoint. Read-only: they are
    /// derived from the live credentials and the public flow switch (see
    /// [`derived_auth_methods`]), and a write ignores this field.
    pub token_endpoint_auth_methods: Vec<TokenEndpointAuthMethod>,
    /// Whether the public client flow is enabled, which also lists `none`.
    pub allow_public_client_flow: bool,
    pub require_pushed_authorization_requests: bool,
    pub skip_consent: bool,
    /// Allow browser requests from the origins of the redirect URIs.
    pub cors_enabled: bool,
    /// OAuth rules for this client's authorization-code exchanges. `None`
    /// inherits the live global `openid_connect.oauth_version` setting.
    pub oauth_version: Option<OAuthProtocolVersion>,
    /// Format of access tokens issued to this client. `None` inherits the live
    /// global `openid_connect.default_access_token_format` setting.
    pub access_token_format: Option<AccessTokenFormat>,
    /// Include the standard claims covered by the granted scopes in issued ID
    /// Tokens, matching implicit-flow behaviour.
    pub include_scoped_claims_in_id_token: bool,
    /// Include the standard user claims covered by the granted scopes in access
    /// tokens issued for a user.
    pub include_scoped_claims_in_access_token: bool,
}

/// OpenID Connect registration metadata beyond the core protocol settings:
/// logout channels, application links, subject identifiers, authentication
/// requirements and JOSE algorithm choices. It is edited as one unit and kept
/// separate from [`ClientProtocolSettings`] so a protocol-settings update never
/// resets it.
///
/// Algorithm lists hold registered JOSE names (`ES256`, `RSA-OAEP`,
/// `A128GCM`) and an empty list leaves the provider default in force. Response
/// signing and encryption lists are ordered preferences the runtime tries in
/// turn; request object and client assertion lists are allow-lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientAdvancedSettings {
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: bool,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: bool,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub contacts: Vec<String>,
    /// Pairwise subjects derive from the sector identifier host, or from the
    /// first redirect URI host when no sector identifier is registered.
    pub subject_type: SubjectType,
    pub sector_identifier_uri: Option<String>,
    pub default_max_age: Option<i32>,
    pub require_auth_time: bool,
    pub default_acr_values: Vec<String>,
    pub id_token_signed_response_algs: Vec<String>,
    /// Empty follows `id_token_signed_response_algs`.
    pub access_token_signed_response_algs: Vec<String>,
    pub id_token_encrypted_response_algs: Vec<String>,
    pub id_token_encrypted_response_encs: Vec<String>,
    pub userinfo_signed_response_algs: Vec<String>,
    pub userinfo_encrypted_response_algs: Vec<String>,
    pub userinfo_encrypted_response_encs: Vec<String>,
    pub request_object_signing_algs: Vec<String>,
    pub request_object_encryption_algs: Vec<String>,
    pub request_object_encryption_encs: Vec<String>,
    pub request_uris: Vec<String>,
    pub token_endpoint_auth_signing_algs: Vec<String>,
    pub initiate_login_uri: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClientFilter {
    /// Matches the name, or the exact client ID.
    pub query: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ClientOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
    NameAsc,
    NameDesc,
}

impl ClientOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
            Self::NameAsc => 2,
            Self::NameDesc => 3,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc | Self::NameDesc)
    }
}

/// Grant types a client may use when its registration omitted `grant_types`.
///
/// RFC 7591 §2 defines `authorization_code` as the registration default, so a
/// stored `None` (legacy rows and registrations that omitted the field) allows
/// only the code flow. An explicitly registered empty list allows no grant.
pub const DEFAULT_GRANT_TYPES: [GrantType; 1] = [GrantType::AuthorizationCode];
pub const DEFAULT_TOKEN_ENDPOINT_AUTH_METHODS: [TokenEndpointAuthMethod; 1] =
    [TokenEndpointAuthMethod::ClientSecretBasic];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenIdConnectClientMetadata {
    pub post_logout_redirect_uris: Option<Vec<Url>>,
    pub frontchannel_logout_uri: Option<Url>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub backchannel_logout_uri: Option<Url>,
    pub backchannel_logout_session_required: Option<bool>,
    pub response_types: Option<Vec<ResponseType>>,
    pub grant_types: Option<Vec<GrantType>>,
    pub contacts: Option<Vec<String>>,
    pub logo_uri: Option<Url>,
    pub client_uri: Option<Url>,
    pub policy_uri: Option<Url>,
    pub tos_uri: Option<Url>,
    pub sector_identifier_uri: Option<Url>,
    pub subject_type: Option<SubjectType>,
    pub id_token_signed_response_algs: Option<Vec<JwsAlgorithm>>,
    pub id_token_encrypted_response_algs: Option<Vec<JwaEncryptionAlgorithm>>,
    pub id_token_encrypted_response_encs: Option<Vec<JweContentEncryption>>,
    pub userinfo_signed_response_algs: Option<Vec<JwsAlgorithm>>,
    pub userinfo_encrypted_response_algs: Option<Vec<JwaEncryptionAlgorithm>>,
    pub userinfo_encrypted_response_encs: Option<Vec<JweContentEncryption>>,
    pub request_object_signing_algs: Option<Vec<JwsAlgorithm>>,
    pub request_object_encryption_algs: Option<Vec<JwaEncryptionAlgorithm>>,
    pub request_object_encryption_encs: Option<Vec<JweContentEncryption>>,
    pub token_endpoint_auth_methods: Option<Vec<TokenEndpointAuthMethod>>,
    pub token_endpoint_auth_signing_algs: Option<Vec<JwsAlgorithm>>,
    pub default_max_age: Option<i32>,
    pub require_auth_time: Option<bool>,
    pub default_acr_values: Option<Vec<AuthenticationContextClass>>,
    pub initiate_login_uri: Option<Url>,
    pub request_uris: Option<Vec<Url>>,
    pub settings: OpenIdConnectClientSettings,
}

impl OpenIdConnectClientMetadata {
    /// Grant types this registration permits.
    ///
    /// `None` falls back to [`DEFAULT_GRANT_TYPES`]; `Some([])` permits none.
    #[must_use]
    pub fn effective_grant_types(&self) -> &[GrantType] {
        self.grant_types.as_deref().unwrap_or(&DEFAULT_GRANT_TYPES)
    }

    #[must_use]
    pub fn allows_grant(&self, grant: GrantType) -> bool {
        self.effective_grant_types().contains(&grant)
    }

    #[must_use]
    pub fn effective_token_endpoint_auth_methods(&self) -> &[TokenEndpointAuthMethod] {
        self.token_endpoint_auth_methods
            .as_deref()
            .unwrap_or(&DEFAULT_TOKEN_ENDPOINT_AUTH_METHODS)
    }

    #[must_use]
    pub fn allows_token_endpoint_auth_method(&self, method: TokenEndpointAuthMethod) -> bool {
        (method != TokenEndpointAuthMethod::None || self.settings.allow_public_client_flow)
            && self
                .effective_token_endpoint_auth_methods()
                .contains(&method)
    }
}

pub fn pairwise_subject_identifier(
    user_oid: Uuid,
    sector_identifier: &str,
    issuer: &Url,
) -> String {
    let mut digest = Sha256::new();
    digest.update(sector_identifier.as_bytes());
    digest.update(b"\0");
    digest.update(user_oid.as_bytes());
    digest.update(b"\0");
    digest.update(issuer.as_str().as_bytes());
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

/// Allowed CORS origins derived from a client's registered HTTP(S) redirect URIs.
#[must_use]
pub fn cors_origins_for_client(
    settings: &OpenIdConnectClientSettings,
    platforms: &[OpenIdConnectClientPlatform],
) -> Vec<String> {
    if !settings.cors_enabled {
        return Vec::new();
    }

    let mut origins: Vec<_> = platforms
        .iter()
        .flat_map(|platform| &platform.redirect_uris)
        .filter_map(|uri| Url::parse(uri).ok())
        .filter(|uri| matches!(uri.scheme(), "http" | "https"))
        .map(|uri| uri.origin().ascii_serialization())
        .collect();
    origins.sort_unstable();
    origins.dedup();
    origins
}

/// Default built-in protocol scope codes assigned to newly created interactive clients.
#[must_use]
pub fn default_protocol_scope_codes(settings: &ClientProtocolSettings) -> Vec<&'static str> {
    let grants = &settings.grant_types;
    let interactive =
        grants.contains(&GrantType::AuthorizationCode) || grants.contains(&GrantType::DeviceCode);
    if !interactive {
        return Vec::new();
    }
    let mut codes = vec!["openid", "profile", "email"];
    if grants.contains(&GrantType::RefreshToken) {
        codes.push("offline_access");
    }
    codes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenIdConnectClient {
    client: Client,
    metadata: OpenIdConnectClientMetadata,
    platforms: Vec<OpenIdConnectClientPlatform>,
    assigned_scopes: Vec<String>,
    cors_origins: Vec<String>,
}

impl OpenIdConnectClient {
    pub fn new(
        client: Client,
        metadata: OpenIdConnectClientMetadata,
        platforms: Vec<OpenIdConnectClientPlatform>,
        assigned_scopes: Vec<String>,
    ) -> Result<Self, InvalidOpenIdConnectClientError> {
        if client.protocol != ClientProtocol::OpenIdConnect {
            return Err(InvalidOpenIdConnectClientError);
        }

        Ok(Self {
            client,
            metadata,
            platforms,
            assigned_scopes,
            cors_origins: Vec::new(),
        })
    }

    #[must_use]
    pub fn with_cors_origins(mut self, cors_origins: Vec<String>) -> Self {
        self.cors_origins = cors_origins;
        self
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn metadata(&self) -> &OpenIdConnectClientMetadata {
        &self.metadata
    }

    pub fn platforms(&self) -> &[OpenIdConnectClientPlatform] {
        &self.platforms
    }

    #[must_use]
    pub fn cors_origins(&self) -> &[String] {
        &self.cors_origins
    }

    #[must_use]
    pub fn protocol_settings(&self) -> ClientProtocolSettings {
        ClientProtocolSettings {
            platforms: self.platforms.clone(),
            post_logout_redirect_uris: self
                .metadata
                .post_logout_redirect_uris
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect(),
            grant_types: self.metadata.effective_grant_types().to_vec(),
            token_endpoint_auth_methods: self
                .metadata
                .effective_token_endpoint_auth_methods()
                .to_vec(),
            allow_public_client_flow: self.metadata.settings.allow_public_client_flow,
            require_pushed_authorization_requests: self
                .metadata
                .settings
                .require_pushed_authorization_requests,
            skip_consent: self.metadata.settings.skip_consent,
            cors_enabled: self.metadata.settings.cors_enabled,
            oauth_version: self.metadata.settings.oauth_version,
            access_token_format: self.metadata.settings.access_token_format,
            include_scoped_claims_in_id_token: self
                .metadata
                .settings
                .include_scoped_claims_in_id_token,
            include_scoped_claims_in_access_token: self
                .metadata
                .settings
                .include_scoped_claims_in_access_token,
        }
    }

    #[must_use]
    pub fn advanced_settings(&self) -> ClientAdvancedSettings {
        fn names<T: ToString>(values: Option<&Vec<T>>) -> Vec<String> {
            values
                .into_iter()
                .flatten()
                .map(ToString::to_string)
                .collect()
        }

        fn url(value: Option<&Url>) -> Option<String> {
            value.map(ToString::to_string)
        }

        let metadata = &self.metadata;
        ClientAdvancedSettings {
            frontchannel_logout_uri: url(metadata.frontchannel_logout_uri.as_ref()),
            frontchannel_logout_session_required: metadata
                .frontchannel_logout_session_required
                .unwrap_or(false),
            backchannel_logout_uri: url(metadata.backchannel_logout_uri.as_ref()),
            backchannel_logout_session_required: metadata
                .backchannel_logout_session_required
                .unwrap_or(false),
            logo_uri: url(metadata.logo_uri.as_ref()),
            client_uri: url(metadata.client_uri.as_ref()),
            policy_uri: url(metadata.policy_uri.as_ref()),
            tos_uri: url(metadata.tos_uri.as_ref()),
            contacts: metadata.contacts.clone().unwrap_or_default(),
            subject_type: metadata.subject_type.unwrap_or_default(),
            sector_identifier_uri: url(metadata.sector_identifier_uri.as_ref()),
            default_max_age: metadata.default_max_age,
            require_auth_time: metadata.require_auth_time.unwrap_or(false),
            default_acr_values: metadata
                .default_acr_values
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect(),
            id_token_signed_response_algs: names(metadata.id_token_signed_response_algs.as_ref()),
            access_token_signed_response_algs: names(Some(
                &metadata.settings.access_token_signed_response_algs,
            )),
            id_token_encrypted_response_algs: names(
                metadata.id_token_encrypted_response_algs.as_ref(),
            ),
            id_token_encrypted_response_encs: names(
                metadata.id_token_encrypted_response_encs.as_ref(),
            ),
            userinfo_signed_response_algs: names(metadata.userinfo_signed_response_algs.as_ref()),
            userinfo_encrypted_response_algs: names(
                metadata.userinfo_encrypted_response_algs.as_ref(),
            ),
            userinfo_encrypted_response_encs: names(
                metadata.userinfo_encrypted_response_encs.as_ref(),
            ),
            request_object_signing_algs: names(metadata.request_object_signing_algs.as_ref()),
            request_object_encryption_algs: names(metadata.request_object_encryption_algs.as_ref()),
            request_object_encryption_encs: names(metadata.request_object_encryption_encs.as_ref()),
            request_uris: metadata
                .request_uris
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect(),
            token_endpoint_auth_signing_algs: names(
                metadata.token_endpoint_auth_signing_algs.as_ref(),
            ),
            initiate_login_uri: url(metadata.initiate_login_uri.as_ref()),
        }
    }

    #[must_use]
    pub fn single_redirect_uri(&self) -> Option<&str> {
        let mut registered = self
            .platforms
            .iter()
            .flat_map(|platform| platform.redirect_uris.iter());
        registered
            .next()
            .filter(|_| registered.next().is_none())
            .map(String::as_str)
    }

    pub fn has_redirect_uri_str(&self, raw_redirect_uri: &str) -> bool {
        let Ok(requested) = Url::parse(raw_redirect_uri) else {
            return false;
        };
        self.platforms.iter().any(|platform| {
            platform.redirect_uris.iter().any(|registered| {
                let Ok(registered_url) = Url::parse(registered) else {
                    return false;
                };
                if !platform
                    .platform
                    .allows_redirect_uri_scheme(&registered_url)
                    || !platform.platform.allows_redirect_uri_scheme(&requested)
                {
                    return false;
                }
                if registered == raw_redirect_uri {
                    return true;
                }
                let raw_host = match registered_url.host() {
                    Some(Host::Domain("localhost")) => "http://localhost",
                    Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST => "http://127.0.0.1",
                    Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST => "http://[::1]",
                    _ => return false,
                };
                if platform.platform != OpenIdConnectClientPlatformType::Native
                    || registered_url.scheme() != "http"
                    || requested.host() != registered_url.host()
                {
                    return false;
                }
                let Some(registered_suffix) = registered.strip_prefix(raw_host) else {
                    return false;
                };
                let Some(requested_suffix) = raw_redirect_uri.strip_prefix(raw_host) else {
                    return false;
                };
                matches!(
                    (
                        strip_loopback_port(registered_suffix),
                        strip_loopback_port(requested_suffix),
                    ),
                    (Some(registered_path), Some(requested_path))
                        if registered_path == requested_path
                )
            })
        })
    }

    pub fn assigned_scopes(&self) -> &[String] {
        &self.assigned_scopes
    }

    pub fn has_assigned_scope(&self, scope_name: &str) -> bool {
        self.assigned_scopes
            .iter()
            .any(|assigned| scope::scope_pattern_matches(assigned, scope_name))
    }

    /// Whether this client's registration permits the given grant type.
    #[must_use]
    pub fn allows_grant(&self, grant: GrantType) -> bool {
        self.metadata.allows_grant(grant)
    }

    /// Whether this client may request the given `response_type`, which
    /// requires every grant the response type relies on.
    #[must_use]
    pub fn allows_response_type(&self, response_type: &ResponseType) -> bool {
        self.metadata
            .response_types
            .as_ref()
            .is_none_or(|registered| registered.contains(response_type))
            && response_type
                .required_grants()
                .iter()
                .all(|grant| self.allows_grant(*grant))
    }

    pub fn subject_identifier(&self, user_oid: Uuid, issuer: &Url) -> String {
        match self.metadata.subject_type.unwrap_or(SubjectType::Public) {
            SubjectType::Public => crate::protocol::identifier::user_subject(user_oid),
            SubjectType::Pairwise => {
                let sector_identifier = self
                    .metadata
                    .sector_identifier_uri
                    .as_ref()
                    .and_then(Url::host_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        self.platforms
                            .iter()
                            .flat_map(|platform| platform.redirect_uris.iter())
                            .find_map(|raw| {
                                Url::parse(raw)
                                    .ok()
                                    .and_then(|uri| uri.host_str().map(str::to_owned))
                            })
                    });
                let fallback = self.client.oid.as_uuid().to_string();
                pairwise_subject_identifier(
                    user_oid,
                    sector_identifier.as_deref().unwrap_or(fallback.as_str()),
                    issuer,
                )
            }
        }
    }
}

/// Native loopback redirects may vary only in their port component.
fn strip_loopback_port(suffix: &str) -> Option<&str> {
    let Some(after_colon) = suffix.strip_prefix(':') else {
        return Some(suffix);
    };
    let end = after_colon
        .find(['/', '?', '#'])
        .unwrap_or(after_colon.len());
    after_colon[..end].parse::<u16>().ok()?;
    Some(&after_colon[end..])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidOpenIdConnectClientError;

impl FmtDisplay for InvalidOpenIdConnectClientError {
    fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
        f.write_str("client protocol must be openid_connect")
    }
}

impl Error for InvalidOpenIdConnectClientError {}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use jiff::Timestamp;
    use url::Url;
    use uuid::Uuid;

    use super::{
        Client, ClientOid, ClientProtocol, GrantType, OAuthProtocolVersion, OpenIdConnectClient,
        OpenIdConnectClientMetadata, OpenIdConnectClientPlatform, OpenIdConnectClientPlatformType,
        OpenIdConnectClientSettings, pairwise_subject_identifier,
    };
    use crate::oauth_grant::ResponseType;

    fn dummy_client(protocol: ClientProtocol) -> Client {
        Client {
            oid: ClientOid::from_uuid(Uuid::nil()),
            protocol,
            name: "Example RP".to_string(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version: Uuid::nil(),
            created_at: Timestamp::now(),
            updated_at: None,
        }
    }

    #[test]
    fn parses_openid_connect_protocol() {
        let protocol = ClientProtocol::from_str("openid_connect").unwrap();
        assert_eq!(protocol, ClientProtocol::OpenIdConnect);
    }

    #[test]
    fn preserves_unknown_protocols() {
        let protocol = ClientProtocol::from_str("custom-protocol").unwrap();
        assert_eq!(
            protocol,
            ClientProtocol::Other("custom-protocol".to_string())
        );
    }

    #[test]
    fn rejects_empty_protocols() {
        assert!(ClientProtocol::from_str("").is_err());
    }

    #[test]
    fn pairwise_subject_identifier_uses_sector_identifier() {
        let user_oid = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let issuer = Url::parse("https://identity.example.com/").unwrap();
        let sector_a = Url::parse("https://rp-a.example.com/sector.json").unwrap();
        let sector_b = Url::parse("https://rp-b.example.com/sector.json").unwrap();

        let subject_a = pairwise_subject_identifier(user_oid, "rp-a.example.com", &issuer);
        let subject_a_from_uri =
            pairwise_subject_identifier(user_oid, sector_a.host_str().unwrap(), &issuer);
        let subject_b =
            pairwise_subject_identifier(user_oid, sector_b.host_str().unwrap(), &issuer);

        assert_eq!(subject_a, subject_a_from_uri);
        assert_ne!(subject_a, user_oid.to_string());
        assert_ne!(subject_a, subject_b);
    }

    #[test]
    fn rejects_non_openid_connect_clients() {
        let client = dummy_client(ClientProtocol::Other("saml".to_string()));
        let metadata = OpenIdConnectClientMetadata::default();
        assert!(OpenIdConnectClient::new(client, metadata, vec![], vec![]).is_err());
    }

    #[test]
    fn accepts_redirect_uri_from_any_client_platform() {
        let client = dummy_client(ClientProtocol::OpenIdConnect);
        let metadata = OpenIdConnectClientMetadata::default();

        let oidc_client = OpenIdConnectClient::new(
            client,
            metadata,
            vec![
                OpenIdConnectClientPlatform {
                    platform: OpenIdConnectClientPlatformType::Web,
                    redirect_uris: vec![
                        "https://rp.example.com/callback".to_owned(),
                        "http://localhost:3000/callback".to_owned(),
                        "http://localhost:53000".to_owned(),
                        "http://rp.example.com/callback".to_owned(),
                    ],
                },
                OpenIdConnectClientPlatform {
                    platform: OpenIdConnectClientPlatformType::Native,
                    redirect_uris: vec![
                        "com.example.app:/callback".to_owned(),
                        "http://127.0.0.1:49152/callback?source=app".to_owned(),
                        "http://127.0.0.1:49152".to_owned(),
                    ],
                },
            ],
            vec![],
        )
        .unwrap();

        assert!(oidc_client.has_redirect_uri_str("https://rp.example.com/callback"));
        assert!(!oidc_client.has_redirect_uri_str("https://rp.example.com/callback/"));
        assert!(oidc_client.has_redirect_uri_str("http://localhost:3000/callback"));
        assert!(!oidc_client.has_redirect_uri_str("http://localhost:3000/callback/"));
        assert!(oidc_client.has_redirect_uri_str("http://localhost:53000"));
        assert!(!oidc_client.has_redirect_uri_str("http://localhost:53000/"));
        assert!(!oidc_client.has_redirect_uri_str("http://localhost:53000?source=other"));
        assert!(!oidc_client.has_redirect_uri_str("http://localhost:53001"));
        assert!(!oidc_client.has_redirect_uri_str("http://rp.example.com/callback"));
        assert!(!oidc_client.has_redirect_uri_str("http://localhost.evil.test:3000/callback"));
        assert!(oidc_client.has_redirect_uri_str("com.example.app:/callback"));
        assert!(oidc_client.has_redirect_uri_str("http://127.0.0.1:55000/callback?source=app"));
        assert!(oidc_client.has_redirect_uri_str("http://127.0.0.1:55000"));
        assert!(!oidc_client.has_redirect_uri_str("http://127.0.0.1:55000/"));
        assert!(!oidc_client.has_redirect_uri_str("http://127.0.0.1:55000/callback/?source=app"));
        assert!(oidc_client.has_redirect_uri_str("http://127.0.0.1:80/callback?source=app"));
        assert!(!oidc_client.has_redirect_uri_str("http://127.0.0.1:55000/callback/?source=other"));
        assert!(!oidc_client.has_redirect_uri_str("http://127.0.0.1:55000/other?source=app"));
        assert!(!oidc_client.has_redirect_uri_str("http://127.0.0.2:55000/callback?source=app"));
        assert!(!oidc_client.has_redirect_uri_str("https://RP.example.com/callback"));
        assert!(!oidc_client.has_redirect_uri_str("https://rp.example.com:443/callback"));
        assert!(!oidc_client.has_redirect_uri_str("https://rp.example.com/other"));
    }

    #[test]
    fn native_localhost_redirect_allows_variable_port_in_both_oauth_versions() {
        for oauth_version in [OAuthProtocolVersion::V2_0, OAuthProtocolVersion::V2_1] {
            let client = dummy_client(ClientProtocol::OpenIdConnect);
            let metadata = OpenIdConnectClientMetadata {
                settings: OpenIdConnectClientSettings {
                    require_pushed_authorization_requests: false,
                    oauth_version: Some(oauth_version),
                    ..Default::default()
                },
                ..Default::default()
            };
            let oidc_client = OpenIdConnectClient::new(
                client,
                metadata,
                vec![OpenIdConnectClientPlatform {
                    platform: OpenIdConnectClientPlatformType::Native,
                    redirect_uris: vec![
                        "http://localhost:53000/callback?source=app".to_owned(),
                        "http://localhost:53000".to_owned(),
                    ],
                }],
                vec![],
            )
            .unwrap();

            assert!(oidc_client.has_redirect_uri_str("http://localhost:49152/callback?source=app"));
            assert!(oidc_client.has_redirect_uri_str("http://localhost:49152"));
            assert!(!oidc_client.has_redirect_uri_str("http://localhost:49152/"));
            assert!(!oidc_client.has_redirect_uri_str("http://localhost:49152/callback/"));
            assert!(
                !oidc_client.has_redirect_uri_str("http://localhost:49152/callback?source=other")
            );
            assert!(
                !oidc_client.has_redirect_uri_str("http://app.localhost:49152/callback?source=app")
            );
            assert!(
                !oidc_client
                    .has_redirect_uri_str("http://localhost.evil.test:49152/callback?source=app")
            );
        }
    }

    #[test]
    fn stores_assigned_scope_names() {
        let client = dummy_client(ClientProtocol::OpenIdConnect);
        let metadata = OpenIdConnectClientMetadata::default();
        let oidc_client = OpenIdConnectClient::new(
            client,
            metadata,
            vec![],
            vec!["openid".to_string(), "email".to_string()],
        )
        .unwrap();

        assert!(oidc_client.has_assigned_scope("openid"));
        assert!(oidc_client.has_assigned_scope("email"));
        assert!(!oidc_client.has_assigned_scope("profile"));
    }

    fn client_with_grant_types(grant_types: Option<Vec<GrantType>>) -> OpenIdConnectClient {
        let client = dummy_client(ClientProtocol::OpenIdConnect);
        let metadata = OpenIdConnectClientMetadata {
            grant_types,
            ..OpenIdConnectClientMetadata::default()
        };
        OpenIdConnectClient::new(client, metadata, vec![], vec![]).unwrap()
    }

    #[test]
    fn omitted_grant_types_default_to_authorization_code() {
        let client = client_with_grant_types(None);

        assert!(client.allows_grant(GrantType::AuthorizationCode));
        assert!(!client.allows_grant(GrantType::Implicit));
        assert!(!client.allows_grant(GrantType::RefreshToken));
        assert!(!client.allows_grant(GrantType::DeviceCode));
    }

    #[test]
    fn empty_grant_types_allow_no_grant() {
        let client = client_with_grant_types(Some(vec![]));

        assert!(!client.allows_grant(GrantType::AuthorizationCode));
        assert!(!client.allows_grant(GrantType::Implicit));
        assert!(!client.allows_grant(GrantType::RefreshToken));
    }

    #[test]
    fn explicit_grant_types_allow_only_the_registered_grants() {
        let client = client_with_grant_types(Some(vec![GrantType::DeviceCode]));

        assert!(client.allows_grant(GrantType::DeviceCode));
        assert!(!client.allows_grant(GrantType::AuthorizationCode));
        assert!(!client.allows_grant(GrantType::RefreshToken));
    }

    #[test]
    fn hybrid_response_types_require_code_and_implicit_grants() {
        let code_only = client_with_grant_types(Some(vec![GrantType::AuthorizationCode]));
        let implicit_only = client_with_grant_types(Some(vec![GrantType::Implicit]));
        let both = client_with_grant_types(Some(vec![
            GrantType::AuthorizationCode,
            GrantType::Implicit,
        ]));

        assert!(code_only.allows_response_type(&ResponseType::Code));
        assert!(!code_only.allows_response_type(&ResponseType::IdToken));
        assert!(!code_only.allows_response_type(&ResponseType::CodeIdToken));

        assert!(implicit_only.allows_response_type(&ResponseType::IdToken));
        assert!(implicit_only.allows_response_type(&ResponseType::TokenIdToken));
        assert!(!implicit_only.allows_response_type(&ResponseType::Code));
        assert!(!implicit_only.allows_response_type(&ResponseType::CodeIdToken));

        assert!(both.allows_response_type(&ResponseType::CodeIdToken));
        assert!(both.allows_response_type(&ResponseType::CodeTokenIdToken));
    }

    #[test]
    fn registered_response_types_restrict_allowed_responses_even_with_both_grants() {
        let base = client_with_grant_types(Some(vec![
            GrantType::AuthorizationCode,
            GrantType::Implicit,
        ]));
        let mut metadata = base.metadata().clone();
        metadata.response_types = Some(vec![ResponseType::Code]);
        let client = OpenIdConnectClient::new(
            base.client().clone(),
            metadata,
            base.platforms().to_vec(),
            base.assigned_scopes().to_vec(),
        )
        .unwrap();

        assert!(client.allows_response_type(&ResponseType::Code));
        assert!(!client.allows_response_type(&ResponseType::IdToken));
        assert!(!client.allows_response_type(&ResponseType::CodeIdToken));
    }

    #[test]
    fn device_code_grant_uses_the_rfc_8628_urn() {
        let urn = "urn:ietf:params:oauth:grant-type:device_code";

        assert_eq!(urn.parse::<GrantType>().unwrap(), GrantType::DeviceCode);
        assert_eq!(GrantType::DeviceCode.to_string(), urn);
    }
}
