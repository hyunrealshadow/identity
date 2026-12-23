use crate::graphql::schema::scalar::DateTime;
use async_graphql::{Enum, ID, InputObject, Object, SimpleObject};
use identity_application::{
    authorization::ManagementTarget,
    key::management::{ManagedKeyFilter, ManagedKeyStatus, ManagedKeyUse, ManagedKeyView},
};
pub(crate) use identity_domain::global_id::kind::Key as KeyGlobalId;
use identity_domain::{authorization::ManagementScope, global_id::GlobalId};

use crate::graphql::schema::{
    access::access, global_id::key_global_id, management_guard::ManagementGuard,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(name = "KeyUse", remote = "ManagedKeyUse")]
pub(crate) enum KeyUseValue {
    /// Signs tokens; its public part is published in the JWKS.
    Signing,
    /// Decrypts Request Objects that clients encrypt to this instance; its
    /// public part is published in the JWKS.
    RequestEncryption,
    /// Protects sessions, tokens and cursors.
    DataProtection,
    /// Computes the pseudonyms that stand in for user and session IDs in logs
    /// and traces.
    Pseudonymization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(name = "KeyStatus", remote = "ManagedKeyStatus")]
pub(crate) enum KeyStatusValue {
    /// Used for new signatures, new encryption or new pseudonyms.
    Active,
    /// Replaced by a successor; still verifies or decrypts until it expires.
    Retired,
    Expired,
    Revoked,
}

#[derive(Clone, Default, InputObject)]
pub(crate) struct KeyFilter {
    #[graphql(name = "use")]
    pub key_use: Option<KeyUseValue>,
    #[graphql(validator(max_items = 4))]
    pub statuses: Option<Vec<KeyStatusValue>>,
}

impl KeyFilter {
    pub(crate) fn into_application(self) -> ManagedKeyFilter {
        ManagedKeyFilter {
            key_use: self.key_use.map(Into::into),
            statuses: self
                .statuses
                .unwrap_or_default()
                .into_iter()
                .map(Into::into)
                .collect(),
        }
    }
}

pub(crate) struct KeyNode {
    view: ManagedKeyView,
}

impl KeyNode {
    pub(crate) fn new(view: ManagedKeyView) -> Self {
        Self { view }
    }
}

#[Object(name = "Key")]
impl KeyNode {
    async fn id(&self) -> ID {
        key_global_id(self.view.record.oid)
    }

    /// How operators and relying parties identify the key: the `kid` of a
    /// signing key's signing binding, or the key's own Global ID.
    async fn key_id(&self) -> String {
        self.view
            .record
            .key_ids
            .first()
            .cloned()
            .unwrap_or_else(|| {
                GlobalId::<KeyGlobalId>::from_uuid(self.view.record.oid.as_uuid()).encode()
            })
    }

    #[graphql(name = "use")]
    async fn key_use(&self) -> KeyUseValue {
        self.view.record.key_use.into()
    }

    async fn status(&self) -> KeyStatusValue {
        self.view.status.into()
    }

    /// Whether this key signs new tokens, receives new encrypted requests,
    /// protects new data or makes new pseudonyms on this instance.
    async fn in_use(&self) -> bool {
        self.view.in_use
    }

    /// JWA algorithms of a signing or request encryption key, or the cipher or
    /// MAC of a symmetric key.
    async fn algorithms(&self) -> &[String] {
        &self.view.record.algorithms
    }

    /// `kid` values of a signing or request encryption key.
    async fn key_ids(&self) -> &[String] {
        &self.view.record.key_ids
    }

    async fn has_certificate(&self) -> bool {
        self.view.record.has_certificate
    }

    /// The key this one replaced.
    async fn rotated_from_id(&self) -> Option<ID> {
        self.view.record.rotated_from.map(key_global_id)
    }

    async fn created_at(&self) -> DateTime {
        self.view.record.created_at.into()
    }

    async fn expires_at(&self) -> Option<DateTime> {
        self.view.record.expires_at.map(Into::into)
    }

    async fn rotated_at(&self) -> Option<DateTime> {
        self.view.record.rotated_at.map(Into::into)
    }

    async fn revoked_at(&self) -> Option<DateTime> {
        self.view.record.revoked_at.map(Into::into)
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct KeyLifecycleInput {
    pub id: ID,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(crate) struct RotateKeyPayload {
    key: ManagedKeyView,
    successor: ManagedKeyView,
    client_mutation_id: Option<String>,
}

impl RotateKeyPayload {
    pub(crate) fn new(
        key: ManagedKeyView,
        successor: ManagedKeyView,
        client_mutation_id: Option<String>,
    ) -> Self {
        Self {
            key,
            successor,
            client_mutation_id,
        }
    }
}

#[Object]
impl RotateKeyPayload {
    /// The retired key.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn key(&self) -> Option<KeyNode> {
        Some(KeyNode::new(self.key.clone()))
    }

    /// The key now in use.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn successor(&self) -> Option<KeyNode> {
        Some(KeyNode::new(self.successor.clone()))
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(crate) struct KeyPayload {
    key: ManagedKeyView,
    client_mutation_id: Option<String>,
}

impl KeyPayload {
    pub(crate) fn new(key: ManagedKeyView, client_mutation_id: Option<String>) -> Self {
        Self {
            key,
            client_mutation_id,
        }
    }
}

#[Object]
impl KeyPayload {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn key(&self) -> Option<KeyNode> {
        Some(KeyNode::new(self.key.clone()))
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

/// A JWA algorithm a signing key signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "identity_domain::key::JwaSigningAlgorithm")]
pub(crate) enum SigningAlgorithm {
    #[graphql(name = "ML_DSA_44")]
    MlDsa44,
    #[graphql(name = "ML_DSA_65")]
    MlDsa65,
    #[graphql(name = "ML_DSA_87")]
    MlDsa87,
    #[graphql(name = "RS256")]
    Rs256,
    #[graphql(name = "RS384")]
    Rs384,
    #[graphql(name = "RS512")]
    Rs512,
    #[graphql(name = "PS256")]
    Ps256,
    #[graphql(name = "PS384")]
    Ps384,
    #[graphql(name = "PS512")]
    Ps512,
    #[graphql(name = "ES256")]
    Es256,
    #[graphql(name = "ES384")]
    Es384,
    #[graphql(name = "ES512")]
    Es512,
    #[graphql(name = "ES256K")]
    Es256k,
    #[graphql(name = "EdDSA")]
    EdDsa,
}

/// A key type this instance generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "identity_domain::key::AsymmetricKeyAlgorithm")]
pub(crate) enum KeyAlgorithm {
    #[graphql(name = "ML_DSA_44")]
    MlDsa44,
    #[graphql(name = "ML_DSA_65")]
    MlDsa65,
    #[graphql(name = "ML_DSA_87")]
    MlDsa87,
    #[graphql(name = "ML_KEM_768_X25519")]
    MlKem768X25519,
    #[graphql(name = "ML_KEM_768")]
    MlKem768,
    #[graphql(name = "ML_KEM_1024")]
    MlKem1024,
    #[graphql(name = "RSA_2048")]
    Rsa2048,
    #[graphql(name = "RSA_3072")]
    Rsa3072,
    #[graphql(name = "RSA_4096")]
    Rsa4096,
    #[graphql(name = "ECDSA_P256")]
    EcdsaP256,
    #[graphql(name = "ECDSA_P384")]
    EcdsaP384,
    #[graphql(name = "ECDSA_P521")]
    EcdsaP521,
    #[graphql(name = "ECDSA_SECP256K1")]
    EcdsaSecp256k1,
    #[graphql(name = "ED25519")]
    Ed25519,
    #[graphql(name = "ED448")]
    Ed448,
    #[graphql(name = "X25519")]
    X25519,
    #[graphql(name = "X448")]
    X448,
}

#[derive(Clone, InputObject)]
pub(crate) struct CreateSigningKeyInput {
    pub algorithm: SigningAlgorithm,
    /// A key the algorithm signs with, from `signingKeyAlgorithms`. Needed
    /// only where it offers several (EdDSA); omitted selects its default.
    pub key_algorithm: Option<KeyAlgorithm>,
    /// Whether this key's algorithm becomes the instance-wide default signing
    /// algorithm for clients without an explicit override.
    pub set_as_default: Option<bool>,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct CreateRequestEncryptionKeyInput {
    /// The JOSE `alg` the key decrypts, such as `HPKE-9`: one of the
    /// `algorithms` its key type lists. A key serves one algorithm only.
    #[graphql(validator(chars_max_length = 32))]
    pub algorithm: String,
    /// A key from `requestEncryptionKeyAlgorithms`.
    pub key_algorithm: KeyAlgorithm,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct SetDefaultSigningAlgorithmInput {
    pub algorithm: SigningAlgorithm,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(crate) struct SetDefaultSigningAlgorithmPayload {
    default_signing_algorithm: SigningAlgorithm,
    client_mutation_id: Option<String>,
}

impl SetDefaultSigningAlgorithmPayload {
    pub(crate) fn new(
        default_signing_algorithm: SigningAlgorithm,
        client_mutation_id: Option<String>,
    ) -> Self {
        Self {
            default_signing_algorithm,
            client_mutation_id,
        }
    }
}

#[Object]
impl SetDefaultSigningAlgorithmPayload {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn default_signing_algorithm(&self) -> SigningAlgorithm {
        self.default_signing_algorithm
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

/// An algorithm a new signing key can sign with, and one key it can use.
#[derive(SimpleObject)]
pub(crate) struct SigningKeyAlgorithm {
    algorithm: SigningAlgorithm,
    key_algorithm: KeyAlgorithm,
    /// The key as an operator reads it, such as `ECDSA P-256` or `RSA 3072`.
    key_name: &'static str,
}

impl
    From<(
        identity_domain::key::JwaSigningAlgorithm,
        identity_domain::key::AsymmetricKeyAlgorithm,
    )> for SigningKeyAlgorithm
{
    fn from(
        (algorithm, key): (
            identity_domain::key::JwaSigningAlgorithm,
            identity_domain::key::AsymmetricKeyAlgorithm,
        ),
    ) -> Self {
        Self {
            algorithm: algorithm.into(),
            key_algorithm: key.into(),
            key_name: key.display_name(),
        }
    }
}

/// A key clients can encrypt requests to, and the JWE algorithms it decrypts.
#[derive(SimpleObject)]
pub(crate) struct RequestEncryptionKeyAlgorithm {
    key_algorithm: KeyAlgorithm,
    /// The key as an operator reads it, such as `EC P-256` or `RSA 3072`.
    key_name: &'static str,
    /// JOSE `alg` values, such as `HPKE-9` or `ECDH-ES`.
    algorithms: Vec<&'static str>,
}

impl From<identity_domain::key::AsymmetricKeyAlgorithm> for RequestEncryptionKeyAlgorithm {
    fn from(key: identity_domain::key::AsymmetricKeyAlgorithm) -> Self {
        Self {
            key_algorithm: key.into(),
            key_name: key.encryption_display_name(),
            algorithms: key
                .encryption_algorithms()
                .iter()
                .map(|algorithm| algorithm.as_str())
                .collect(),
        }
    }
}
