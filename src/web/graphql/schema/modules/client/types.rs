use crate::graphql::schema::scalar::DateTime;
use async_graphql::{
    Context, Enum, ID, InputObject, Object, Result as GraphqlResult, SimpleObject,
};
use identity_application::{
    authorization::ManagementTarget,
    client::{
        ClientAdvancedSettings, ClientFilter as ApplicationFilter, ClientOrder as ApplicationOrder,
        ClientPlatform, ClientProtocolSettings,
    },
};
pub(crate) use identity_domain::global_id::kind::Client as ClientGlobalId;
use identity_domain::{
    authorization::ManagementScope,
    client::{
        AccessTokenFormat, ClientCredentialSummary, ClientCredentialType, ClientOid, GrantType,
        OAuthProtocolVersion, OpenIdConnectClient, OpenIdConnectClientPlatformType,
    },
    protocol::{SubjectType, TokenEndpointAuthMethod},
};
use jiff::Timestamp;
use uuid::Uuid;

use super::super::{
    localized::{LocalizedTextInput, LocalizedTextNode},
    scope::{
        client::{ClientScopeConnection, load_client_scopes},
        types::ScopeOrder,
    },
};
use crate::graphql::schema::{
    access::access,
    authorization::request_context,
    connection::page_args,
    error::app_error,
    global_id::{client_global_id, credential_global_id},
    management_guard::ManagementGuard,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "OpenIdConnectClientPlatformType")]
pub(crate) enum ClientPlatformType {
    Web,
    Native,
}

/// OAuth grant type. `IMPLICIT` is shown for existing registrations only and
/// cannot be newly selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "GrantType")]
pub(crate) enum ClientGrantType {
    AuthorizationCode,
    RefreshToken,
    ClientCredentials,
    DeviceCode,
    Implicit,
}

/// Token endpoint client authentication. Derived from the client's active
/// credentials and its public flow switch; it is never set directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "TokenEndpointAuthMethod")]
pub(crate) enum ClientAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    ClientSecretJwt,
    PrivateKeyJwt,
    None,
}

/// OAuth rules for this client's authorization-code exchanges. Omitting the
/// input inherits the live global `openid_connect.oauth_version` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "OAuthProtocolVersion")]
pub(crate) enum ClientOAuthVersion {
    #[graphql(name = "OAUTH_2_0")]
    V2_0,
    #[graphql(name = "OAUTH_2_1")]
    V2_1,
}

/// Format of the access tokens a client receives. Omitting the input inherits
/// the live global `openid_connect.default_access_token_format` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(name = "AccessTokenFormat", remote = "AccessTokenFormat")]
pub(crate) enum AccessTokenFormatValue {
    /// Signed JWT that a resource server can verify on its own.
    Jwt,
    /// Short reference that only this server can resolve.
    Opaque,
}

/// How the `sub` claim is formed for this client's users.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "SubjectType")]
pub(crate) enum ClientSubjectType {
    /// The same identifier for every client.
    Public,
    /// An identifier unique to the client's sector, so separate parties cannot
    /// correlate one user.
    Pairwise,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub(crate) enum ClientCredentialKind {
    ClientSecret,
    PublicKey,
    JwksUri,
}

impl From<&ClientCredentialType> for ClientCredentialKind {
    fn from(value: &ClientCredentialType) -> Self {
        match value {
            ClientCredentialType::ClientSecret => Self::ClientSecret,
            ClientCredentialType::ClientPublicKey => Self::PublicKey,
            ClientCredentialType::ClientJsonWebKeySet => Self::JwksUri,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "ApplicationOrder")]
pub(crate) enum ClientOrder {
    #[graphql(name = "CREATED_AT_ASC")]
    CreatedAtAsc,
    #[graphql(name = "CREATED_AT_DESC")]
    CreatedAtDesc,
    #[graphql(name = "NAME_ASC")]
    NameAsc,
    #[graphql(name = "NAME_DESC")]
    NameDesc,
}

#[derive(Clone, Default, InputObject)]
pub(crate) struct ClientFilter {
    /// Matches the name, or the exact client ID.
    #[graphql(validator(chars_max_length = 255))]
    pub query: Option<String>,
    pub enabled: Option<bool>,
}

impl From<ClientFilter> for ApplicationFilter {
    fn from(filter: ClientFilter) -> Self {
        Self {
            query: filter.query,
            enabled: filter.enabled,
        }
    }
}

pub(crate) struct ClientPlatformNode(ClientPlatform);

#[Object(name = "ClientPlatform")]
impl ClientPlatformNode {
    async fn platform(&self) -> ClientPlatformType {
        self.0.platform.into()
    }

    async fn redirect_uris(&self) -> &[String] {
        &self.0.redirect_uris
    }
}

pub(crate) struct ClientCredentialNode {
    id: ID,
    record: ClientCredentialSummary,
}

impl ClientCredentialNode {
    pub(crate) fn new(record: ClientCredentialSummary) -> Self {
        Self {
            id: credential_global_id(record.oid),
            record,
        }
    }
}

/// Credential metadata. Secret values are never readable.
#[Object(name = "ClientCredential")]
impl ClientCredentialNode {
    async fn id(&self) -> &ID {
        &self.id
    }

    #[graphql(name = "type")]
    async fn kind(&self) -> ClientCredentialKind {
        (&self.record.kind).into()
    }

    /// Identifies the credential without revealing it: the last four
    /// characters of a secret, a key's thumbprint or `kid`, or the JWKS URI.
    /// Masking a secret hint is left to the presentation.
    async fn hint(&self) -> &str {
        &self.record.hint
    }

    /// `null` for a JWKS URI, whose keys refresh from the URI.
    async fn expires_at(&self) -> Option<DateTime> {
        self.record.expires_at.map(Into::into)
    }

    async fn revoked_at(&self) -> Option<DateTime> {
        self.record.revoked_at.map(Into::into)
    }

    /// Neither revoked nor expired.
    async fn active(&self) -> bool {
        self.record.revoked_at.is_none()
            && self
                .record
                .expires_at
                .is_none_or(|expires_at| expires_at > Timestamp::now())
    }

    async fn created_at(&self) -> DateTime {
        self.record.created_at.into()
    }
}

pub(crate) struct ClientNode {
    id: ID,
    record: OpenIdConnectClient,
}

impl ClientNode {
    pub(crate) fn new(record: OpenIdConnectClient) -> Self {
        Self {
            id: client_global_id(record.client().oid),
            record,
        }
    }
}

#[Object(name = "Client")]
impl ClientNode {
    /// Also the OAuth `client_id` used in protocol requests.
    pub(crate) async fn id(&self) -> &ID {
        &self.id
    }

    /// Independent default name; viewers choose matching translations from `names`.
    async fn name(&self) -> &str {
        &self.record.client().name
    }

    async fn description(&self) -> &str {
        self.record.client().description.as_deref().unwrap_or("")
    }

    async fn names(&self) -> Vec<LocalizedTextNode> {
        super::super::localized::nodes(&self.record.client().names)
    }

    async fn descriptions(&self) -> Vec<LocalizedTextNode> {
        super::super::localized::nodes(&self.record.client().descriptions)
    }

    async fn built_in(&self) -> bool {
        self.record.client().built_in
    }

    async fn enabled(&self) -> bool {
        self.record.client().enabled
    }

    async fn platforms(&self) -> Vec<ClientPlatformNode> {
        self.record
            .platforms()
            .iter()
            .cloned()
            .map(ClientPlatformNode)
            .collect()
    }

    async fn post_logout_redirect_uris(&self) -> Vec<String> {
        self.record.protocol_settings().post_logout_redirect_uris
    }

    async fn grant_types(&self) -> Vec<ClientGrantType> {
        self.record
            .metadata()
            .effective_grant_types()
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }

    async fn token_endpoint_auth_methods(&self) -> Vec<ClientAuthMethod> {
        self.record
            .metadata()
            .effective_token_endpoint_auth_methods()
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    }

    /// Whether the public client flow is enabled. A client that registers
    /// `none` still cannot skip authentication while this is off.
    async fn allow_public_client_flow(&self) -> bool {
        self.record.metadata().settings.allow_public_client_flow
    }

    async fn require_pushed_authorization_requests(&self) -> bool {
        self.record
            .metadata()
            .settings
            .require_pushed_authorization_requests
    }

    async fn skip_consent(&self) -> bool {
        self.record.metadata().settings.skip_consent
    }

    async fn cors_enabled(&self) -> bool {
        self.record.metadata().settings.cors_enabled
    }

    /// OAuth rules for this client. `null` inherits the global setting.
    async fn oauth_version(&self) -> Option<ClientOAuthVersion> {
        self.record
            .metadata()
            .settings
            .oauth_version
            .map(Into::into)
    }

    /// Format of this client's access tokens. `null` inherits the global setting.
    async fn access_token_format(&self) -> Option<AccessTokenFormatValue> {
        self.record
            .metadata()
            .settings
            .access_token_format
            .map(Into::into)
    }

    /// Whether issued ID Tokens carry the standard claims the granted scopes cover.
    async fn include_scoped_claims_in_id_token(&self) -> bool {
        self.record
            .metadata()
            .settings
            .include_scoped_claims_in_id_token
    }

    /// Whether access tokens for a user carry the standard claims the granted scopes cover.
    async fn include_scoped_claims_in_access_token(&self) -> bool {
        self.record
            .metadata()
            .settings
            .include_scoped_claims_in_access_token
    }

    /// Logout channels, application links, subject identifiers,
    /// authentication requirements and JOSE algorithm choices.
    async fn advanced_settings(&self) -> ClientAdvancedSettingsNode {
        ClientAdvancedSettingsNode::from(&self.record.advanced_settings())
    }

    /// Browser origins derived from the redirect URIs while CORS is enabled.
    async fn cors_origins(&self) -> &[String] {
        self.record.cors_origins()
    }

    /// UUID optimistic-lock version, shared with scope assignment.
    async fn version(&self) -> Uuid {
        self.record.client().version
    }

    async fn created_at(&self) -> DateTime {
        self.record.client().created_at.into()
    }

    async fn updated_at(&self) -> Option<DateTime> {
        self.record.client().updated_at.map(Into::into)
    }

    /// Credential metadata, newest first.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ClientCredentialsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ClientCredentialsRead))
    )]
    /// Credentials not revoked, expired ones included, newest first.
    async fn credentials(&self, ctx: &Context<'_>) -> GraphqlResult<Vec<ClientCredentialNode>> {
        let records = request_context(ctx)?
            .services()
            .client_management()
            .list_client_credentials(self.record.client().oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(records.into_iter().map(ClientCredentialNode::new).collect())
    }

    /// Which supported algorithms the client's active credentials can serve:
    /// response encryption needs a registered public key, request objects and
    /// `private_key_jwt` assertions a key that verifies them. Derived from the
    /// credentials, so it needs the same read access.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ClientCredentialsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ClientCredentialsRead))
    )]
    async fn key_coverage(&self, ctx: &Context<'_>) -> GraphqlResult<ClientKeyCoverageNode> {
        let services = request_context(ctx)?.services();
        let options = services.oidc().client_metadata_options();
        let union = |lists: [&Vec<String>; 2]| {
            let mut values = Vec::<String>::new();
            for value in lists.into_iter().flatten() {
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
            values
        };
        let coverage = services
            .client_key_coverage()
            .coverage(
                self.record.client().oid,
                &union([
                    &options.id_token_encryption_algs,
                    &options.userinfo_encryption_algs,
                ]),
                &union([
                    &options.request_object_signing_algs,
                    &options.token_endpoint_auth_signing_algs,
                ]),
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(ClientKeyCoverageNode {
            encryption_algs: coverage.encryption_algs,
            verification_algs: coverage.verification_algs,
            remote_keys: coverage.remote_keys,
            secret: coverage.secret,
        })
    }

    /// API and protocol scopes assigned to this client.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ClientsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ClientsRead)),
        complexity = "crate::graphql::schema::connection::nested_page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn scopes(
        &self,
        ctx: &Context<'_>,
        order_by: Option<ScopeOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> GraphqlResult<ClientScopeConnection> {
        let page = page_args(ctx, first, after, last, before)?;
        load_client_scopes(
            ctx,
            request_context(ctx)?,
            self.record.client().oid,
            order_by.unwrap_or_else(ScopeOrder::default_order),
            page,
        )
        .await
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct ClientPlatformInput {
    pub platform: ClientPlatformType,
    #[graphql(validator(max_items = 20))]
    pub redirect_uris: Vec<String>,
}

/// Protocol configuration, replaced as one unit.
#[derive(Clone, InputObject)]
pub(crate) struct ClientSettingsInput {
    #[graphql(validator(max_items = 2))]
    pub platforms: Vec<ClientPlatformInput>,
    #[graphql(default, validator(max_items = 20))]
    pub post_logout_redirect_uris: Vec<String>,
    #[graphql(validator(min_items = 1, max_items = 4))]
    pub grant_types: Vec<ClientGrantType>,
    /// Lets the client authenticate without a credential (PKCE public client
    /// flow); this also lists `NONE` among its token endpoint methods.
    #[graphql(default)]
    pub allow_public_client_flow: bool,
    #[graphql(default)]
    pub require_pushed_authorization_requests: bool,
    #[graphql(default)]
    pub skip_consent: bool,
    #[graphql(default)]
    pub cors_enabled: bool,
    /// Omitting this inherits the live global OAuth version.
    #[graphql(default)]
    pub oauth_version: Option<ClientOAuthVersion>,
    /// Omitting this inherits the live global access token format.
    #[graphql(default)]
    pub access_token_format: Option<AccessTokenFormatValue>,
    #[graphql(default)]
    pub include_scoped_claims_in_id_token: bool,
    #[graphql(default)]
    pub include_scoped_claims_in_access_token: bool,
}

impl From<ClientSettingsInput> for ClientProtocolSettings {
    fn from(input: ClientSettingsInput) -> Self {
        Self {
            platforms: input
                .platforms
                .into_iter()
                .map(|platform| ClientPlatform {
                    platform: platform.platform.into(),
                    redirect_uris: platform.redirect_uris,
                })
                .collect(),
            post_logout_redirect_uris: input.post_logout_redirect_uris,
            grant_types: input.grant_types.into_iter().map(Into::into).collect(),
            token_endpoint_auth_methods: Vec::new(),
            allow_public_client_flow: input.allow_public_client_flow,
            require_pushed_authorization_requests: input.require_pushed_authorization_requests,
            skip_consent: input.skip_consent,
            cors_enabled: input.cors_enabled,
            oauth_version: input.oauth_version.map(Into::into),
            access_token_format: input.access_token_format.map(Into::into),
            include_scoped_claims_in_id_token: input.include_scoped_claims_in_id_token,
            include_scoped_claims_in_access_token: input.include_scoped_claims_in_access_token,
        }
    }
}

/// What a client's active credentials can serve, by JOSE algorithm name.
#[derive(SimpleObject)]
#[graphql(name = "ClientKeyCoverage")]
pub(crate) struct ClientKeyCoverageNode {
    /// ID Token and UserInfo encryption algorithms the client has a
    /// registered public key for.
    encryption_algs: Vec<String>,
    /// Signature algorithms a stored client public key can verify, for
    /// request objects and `private_key_jwt` assertions.
    verification_algs: Vec<String>,
    /// Whether a JWKS URI is registered. Assertion verification also fetches
    /// it, so assertion algorithms outside `verificationAlgs` may still work.
    remote_keys: bool,
    /// Whether an active client secret can verify `client_secret_jwt`
    /// assertions (HMAC algorithms).
    secret: bool,
}

/// Advanced OpenID Connect metadata. Algorithm lists take registered JOSE
/// names; an empty list keeps the provider default. Response signing and
/// encryption lists are tried in order; request object and client assertion
/// lists are allow-lists. Supported values come from `clientMetadataOptions`.
#[derive(SimpleObject)]
#[graphql(name = "ClientAdvancedSettings")]
pub(crate) struct ClientAdvancedSettingsNode {
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: bool,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: bool,
    logo_uri: Option<String>,
    client_uri: Option<String>,
    policy_uri: Option<String>,
    tos_uri: Option<String>,
    contacts: Vec<String>,
    subject_type: ClientSubjectType,
    sector_identifier_uri: Option<String>,
    /// Seconds; `null` sets no default.
    default_max_age: Option<i32>,
    require_auth_time: bool,
    /// Authentication context classes requested when a request names none,
    /// in order of preference; any one of them satisfies the request. Empty
    /// lets the request decide.
    default_acr_values: Vec<String>,
    id_token_signed_response_algs: Vec<String>,
    /// Signing algorithms for JWT access tokens, in order of preference.
    /// Empty follows `idTokenSignedResponseAlgs`.
    access_token_signed_response_algs: Vec<String>,
    id_token_encrypted_response_algs: Vec<String>,
    id_token_encrypted_response_encs: Vec<String>,
    userinfo_signed_response_algs: Vec<String>,
    userinfo_encrypted_response_algs: Vec<String>,
    userinfo_encrypted_response_encs: Vec<String>,
    request_object_signing_algs: Vec<String>,
    request_object_encryption_algs: Vec<String>,
    request_object_encryption_encs: Vec<String>,
    request_uris: Vec<String>,
    token_endpoint_auth_signing_algs: Vec<String>,
    initiate_login_uri: Option<String>,
}

impl From<&ClientAdvancedSettings> for ClientAdvancedSettingsNode {
    fn from(value: &ClientAdvancedSettings) -> Self {
        let value = value.clone();
        Self {
            frontchannel_logout_uri: value.frontchannel_logout_uri,
            frontchannel_logout_session_required: value.frontchannel_logout_session_required,
            backchannel_logout_uri: value.backchannel_logout_uri,
            backchannel_logout_session_required: value.backchannel_logout_session_required,
            logo_uri: value.logo_uri,
            client_uri: value.client_uri,
            policy_uri: value.policy_uri,
            tos_uri: value.tos_uri,
            contacts: value.contacts,
            subject_type: value.subject_type.into(),
            sector_identifier_uri: value.sector_identifier_uri,
            default_max_age: value.default_max_age,
            require_auth_time: value.require_auth_time,
            default_acr_values: value.default_acr_values,
            id_token_signed_response_algs: value.id_token_signed_response_algs,
            access_token_signed_response_algs: value.access_token_signed_response_algs,
            id_token_encrypted_response_algs: value.id_token_encrypted_response_algs,
            id_token_encrypted_response_encs: value.id_token_encrypted_response_encs,
            userinfo_signed_response_algs: value.userinfo_signed_response_algs,
            userinfo_encrypted_response_algs: value.userinfo_encrypted_response_algs,
            userinfo_encrypted_response_encs: value.userinfo_encrypted_response_encs,
            request_object_signing_algs: value.request_object_signing_algs,
            request_object_encryption_algs: value.request_object_encryption_algs,
            request_object_encryption_encs: value.request_object_encryption_encs,
            request_uris: value.request_uris,
            token_endpoint_auth_signing_algs: value.token_endpoint_auth_signing_algs,
            initiate_login_uri: value.initiate_login_uri,
        }
    }
}

/// Advanced OpenID Connect metadata, replaced as one unit. Omitted values
/// clear the field back to the provider default.
#[derive(Clone, InputObject)]
pub(crate) struct ClientAdvancedSettingsInput {
    #[graphql(validator(chars_max_length = 2048))]
    pub frontchannel_logout_uri: Option<String>,
    #[graphql(default)]
    pub frontchannel_logout_session_required: bool,
    #[graphql(validator(chars_max_length = 2048))]
    pub backchannel_logout_uri: Option<String>,
    #[graphql(default)]
    pub backchannel_logout_session_required: bool,
    #[graphql(validator(chars_max_length = 2048))]
    pub logo_uri: Option<String>,
    #[graphql(validator(chars_max_length = 2048))]
    pub client_uri: Option<String>,
    #[graphql(validator(chars_max_length = 2048))]
    pub policy_uri: Option<String>,
    #[graphql(validator(chars_max_length = 2048))]
    pub tos_uri: Option<String>,
    #[graphql(default, validator(max_items = 10))]
    pub contacts: Vec<String>,
    #[graphql(default_with = "ClientSubjectType::Public")]
    pub subject_type: ClientSubjectType,
    #[graphql(validator(chars_max_length = 2048))]
    pub sector_identifier_uri: Option<String>,
    #[graphql(validator(minimum = 0, maximum = 31536000))]
    pub default_max_age: Option<i32>,
    #[graphql(default)]
    pub require_auth_time: bool,
    #[graphql(default, validator(max_items = 5))]
    pub default_acr_values: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub id_token_signed_response_algs: Vec<String>,
    /// Empty follows `idTokenSignedResponseAlgs`.
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub access_token_signed_response_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub id_token_encrypted_response_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub id_token_encrypted_response_encs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub userinfo_signed_response_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub userinfo_encrypted_response_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub userinfo_encrypted_response_encs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub request_object_signing_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub request_object_encryption_algs: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub request_object_encryption_encs: Vec<String>,
    #[graphql(default, validator(max_items = 20))]
    pub request_uris: Vec<String>,
    #[graphql(default, validator(max_items = 16, list, chars_max_length = 32))]
    pub token_endpoint_auth_signing_algs: Vec<String>,
    #[graphql(validator(chars_max_length = 2048))]
    pub initiate_login_uri: Option<String>,
}

impl From<ClientAdvancedSettingsInput> for ClientAdvancedSettings {
    fn from(input: ClientAdvancedSettingsInput) -> Self {
        Self {
            frontchannel_logout_uri: input.frontchannel_logout_uri,
            frontchannel_logout_session_required: input.frontchannel_logout_session_required,
            backchannel_logout_uri: input.backchannel_logout_uri,
            backchannel_logout_session_required: input.backchannel_logout_session_required,
            logo_uri: input.logo_uri,
            client_uri: input.client_uri,
            policy_uri: input.policy_uri,
            tos_uri: input.tos_uri,
            contacts: input.contacts,
            subject_type: input.subject_type.into(),
            sector_identifier_uri: input.sector_identifier_uri,
            default_max_age: input.default_max_age,
            require_auth_time: input.require_auth_time,
            default_acr_values: input.default_acr_values,
            id_token_signed_response_algs: input.id_token_signed_response_algs,
            access_token_signed_response_algs: input.access_token_signed_response_algs,
            id_token_encrypted_response_algs: input.id_token_encrypted_response_algs,
            id_token_encrypted_response_encs: input.id_token_encrypted_response_encs,
            userinfo_signed_response_algs: input.userinfo_signed_response_algs,
            userinfo_encrypted_response_algs: input.userinfo_encrypted_response_algs,
            userinfo_encrypted_response_encs: input.userinfo_encrypted_response_encs,
            request_object_signing_algs: input.request_object_signing_algs,
            request_object_encryption_algs: input.request_object_encryption_algs,
            request_object_encryption_encs: input.request_object_encryption_encs,
            request_uris: input.request_uris,
            token_endpoint_auth_signing_algs: input.token_endpoint_auth_signing_algs,
            initiate_login_uri: input.initiate_login_uri,
        }
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct CreateClientInput {
    #[graphql(validator(chars_min_length = 1, chars_max_length = 256))]
    pub name: String,
    #[graphql(default, validator(chars_max_length = 1024))]
    pub description: String,
    #[graphql(default, validator(max_items = 20))]
    pub names: Vec<LocalizedTextInput>,
    #[graphql(default, validator(max_items = 20))]
    pub descriptions: Vec<LocalizedTextInput>,
    pub settings: ClientSettingsInput,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct UpdateClientInput {
    pub id: ID,
    pub expected_version: Uuid,
    #[graphql(validator(chars_min_length = 1, chars_max_length = 256))]
    pub name: Option<String>,
    #[graphql(validator(chars_max_length = 1024))]
    pub description: Option<String>,
    #[graphql(validator(max_items = 20))]
    pub names: Option<Vec<LocalizedTextInput>>,
    #[graphql(validator(max_items = 20))]
    pub descriptions: Option<Vec<LocalizedTextInput>>,
    pub settings: Option<ClientSettingsInput>,
    /// Omitting this keeps the current advanced metadata.
    pub advanced_settings: Option<ClientAdvancedSettingsInput>,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

/// Enable, disable or delete one client.
#[derive(Clone, InputObject)]
pub(crate) struct ClientStateInput {
    pub id: ID,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct CreateClientSecretInput {
    pub client_id: ID,
    pub expected_version: Uuid,
    #[graphql(default = 365, validator(minimum = 1, maximum = 3650))]
    pub lifetime_days: u32,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

/// Register a public key for `private_key_jwt`.
#[derive(Clone, InputObject)]
pub(crate) struct AddClientPublicKeyInput {
    pub client_id: ID,
    pub expected_version: Uuid,
    /// A PEM public key, a PEM certificate or a single public JWK.
    #[graphql(validator(chars_max_length = 16384))]
    pub key: String,
    /// Required unless `key` is a certificate, whose own expiry is used.
    pub expires_at: Option<DateTime>,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

/// Register a JWKS URI for `private_key_jwt`. Its keys refresh from the URI.
#[derive(Clone, InputObject)]
pub(crate) struct AddClientJwksUriInput {
    pub client_id: ID,
    pub expected_version: Uuid,
    #[graphql(validator(chars_max_length = 2048))]
    pub jwks_uri: String,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

/// Issue a new secret and revoke `credentialId` in the same change.
#[derive(Clone, InputObject)]
pub(crate) struct RotateClientSecretInput {
    pub client_id: ID,
    pub credential_id: ID,
    pub expected_version: Uuid,
    #[graphql(default = 365, validator(minimum = 1, maximum = 3650))]
    pub lifetime_days: u32,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct RevokeClientCredentialInput {
    pub client_id: ID,
    pub credential_id: ID,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(crate) struct ClientPayload {
    record: OpenIdConnectClient,
    client_mutation_id: Option<String>,
}

impl ClientPayload {
    pub(crate) fn new(record: OpenIdConnectClient, client_mutation_id: Option<String>) -> Self {
        Self {
            record,
            client_mutation_id,
        }
    }
}

#[Object]
impl ClientPayload {
    async fn client_id(&self) -> ID {
        client_global_id(self.record.client().oid)
    }

    async fn version(&self) -> Uuid {
        self.record.client().version
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ClientsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ClientsRead))
    )]
    async fn client(&self) -> ClientNode {
        ClientNode::new(self.record.clone())
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(crate) struct DeleteClientPayload {
    pub(crate) client_oid: ClientOid,
    pub(crate) client_mutation_id: Option<String>,
}

#[Object]
impl DeleteClientPayload {
    async fn client_id(&self) -> ID {
        client_global_id(self.client_oid)
    }

    async fn deleted(&self) -> bool {
        true
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

/// A newly issued secret. `secret` is returned only in this response.
pub(crate) struct ClientSecretPayload {
    pub(crate) client_oid: ClientOid,
    pub(crate) version: Uuid,
    pub(crate) credential: ClientCredentialSummary,
    pub(crate) secret: String,
    pub(crate) revoked: Option<ClientCredentialSummary>,
    pub(crate) client_mutation_id: Option<String>,
}

#[Object]
impl ClientSecretPayload {
    async fn client_id(&self) -> ID {
        client_global_id(self.client_oid)
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    async fn credential(&self) -> ClientCredentialNode {
        ClientCredentialNode::new(self.credential.clone())
    }

    /// The plaintext secret. It cannot be read again after this response.
    async fn secret(&self) -> &str {
        &self.secret
    }

    /// The secret revoked by a rotation.
    async fn revoked_credential(&self) -> Option<ClientCredentialNode> {
        self.revoked.clone().map(ClientCredentialNode::new)
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(crate) struct ClientCredentialPayload {
    pub(crate) client_oid: ClientOid,
    pub(crate) version: Uuid,
    pub(crate) credential: ClientCredentialSummary,
    pub(crate) client_mutation_id: Option<String>,
}

#[Object]
impl ClientCredentialPayload {
    async fn client_id(&self) -> ID {
        client_global_id(self.client_oid)
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    async fn credential(&self) -> ClientCredentialNode {
        ClientCredentialNode::new(self.credential.clone())
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}
