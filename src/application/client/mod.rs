pub mod credential;
pub mod public_key;
pub mod service;

use identity_domain::authorization::LocalizedText;
pub use identity_domain::client::{
    AddClientCredentialTransaction, Client, ClientAdvancedSettings, ClientCredentialData,
    ClientCredentialOid, ClientCredentialRecord, ClientCredentialResult,
    ClientCredentialRevokeResult, ClientCredentialSummary, ClientCredentialType, ClientEntityKind,
    ClientFilter, ClientOid, ClientOrder, ClientPlatform, ClientProtocol, ClientProtocolSettings,
    ClientQuery, ClientRepository, ClientRepositoryError, ClientSecretResult,
    ClientStateTransaction, CreateClientSecretTransaction, CreateClientTransaction,
    IssuedClientSecret, MANAGEABLE_GRANT_TYPES, MAX_ALGORITHMS, MAX_CLIENT_DESCRIPTION_LENGTH,
    MAX_CLIENT_NAME_LENGTH, MAX_CONTACT_LENGTH, MAX_CONTACTS, MAX_DEFAULT_ACR_VALUES,
    MAX_DEFAULT_MAX_AGE_SECONDS, MAX_PUBLIC_KEY_INPUT_LENGTH, MAX_PUBLIC_KEY_LIFETIME_DAYS,
    MAX_QUERY_FILTER_LENGTH, MAX_REDIRECT_URIS, MAX_REQUEST_URIS, MAX_SECRET_LIFETIME_DAYS,
    MAX_URI_LENGTH, MIN_PUBLIC_KEY_LIFETIME_DAYS, MIN_SECRET_LIFETIME_DAYS, NewClientSecret,
    OpenIdConnectClient, OpenIdConnectCredentialType, RevokeClientCredentialTransaction,
    UpdateClientTransaction, derived_auth_methods, max_active_credentials,
};
use jiff::Timestamp;
pub use service::ClientManagementService;
use uuid::Uuid;

pub use crate::authorization::{MAX_CLIENT_MUTATION_ID_LENGTH, MAX_REASON_LENGTH};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ClientPageRequest {
    pub filter: ClientFilter,
    pub order: ClientOrder,
    pub page: crate::pagination::PageInput,
}

pub type ClientPage = crate::pagination::Page<
    OpenIdConnectClient,
    crate::pagination::Cursor<crate::pagination::cursor_kind::Client>,
>;

#[derive(Debug, Clone)]
pub struct CreateClientCommand {
    pub name: String,
    pub description: String,
    pub names: Vec<LocalizedText>,
    pub descriptions: Vec<LocalizedText>,
    pub settings: ClientProtocolSettings,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateClientCommand {
    pub client_oid: ClientOid,
    pub expected_version: Uuid,
    pub name: Option<String>,
    pub description: Option<String>,
    pub names: Option<Vec<LocalizedText>>,
    pub descriptions: Option<Vec<LocalizedText>>,
    pub settings: Option<ClientProtocolSettings>,
    pub advanced: Option<ClientAdvancedSettings>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Enable, disable or delete one client.
#[derive(Debug, Clone)]
pub struct ClientStateCommand {
    pub client_oid: ClientOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateClientSecretCommand {
    pub client_oid: ClientOid,
    pub expected_version: Uuid,
    /// A secret to revoke in the same change, for rotation.
    pub replaces: Option<ClientCredentialOid>,
    pub lifetime_days: u32,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RevokeClientCredentialCommand {
    pub client_oid: ClientOid,
    pub credential_oid: ClientCredentialOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Register a public key for `private_key_jwt`. `key` is a PEM public key,
/// a PEM certificate or a single public JWK. A certificate supplies its own
/// expiry; other keys need `expires_at`.
#[derive(Debug, Clone)]
pub struct AddClientPublicKeyCommand {
    pub client_oid: ClientOid,
    pub expected_version: Uuid,
    pub key: String,
    pub expires_at: Option<Timestamp>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Register a JWKS URI for `private_key_jwt`. The key set is fetched once to
/// validate it and refreshed from the URI afterwards, so it does not expire.
#[derive(Debug, Clone)]
pub struct AddClientJwksUriCommand {
    pub client_oid: ClientOid,
    pub expected_version: Uuid,
    pub jwks_uri: String,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}
