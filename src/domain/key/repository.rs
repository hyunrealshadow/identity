use std::error::Error as StdError;

use async_trait::async_trait;
use jiff::Timestamp;
use thiserror::Error;

use crate::{
    authorization::{ManagementAuthority, ManagementAuthorizationError},
    key::{
        GeneratedKeyJwk, JwaSigningAlgorithm, JwkAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyOid,
        KeyStatus, KeyUse, KeyWithMaterial, PublicJwk,
    },
    pagination::{Page, PageWindow, TimestampOidKey},
    secret::{Sealed, Stored},
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFilter {
    pub key_use: Option<KeyUse>,
    pub statuses: Vec<KeyStatus>,
}

pub struct KeyQuery {
    pub filter: KeyFilter,
    pub now: Timestamp,
    pub window: PageWindow<TimestampOidKey>,
}

pub type KeyPageData = Page<KeyDescriptor, TimestampOidKey>;

#[derive(Debug, Clone)]
pub struct CreateKeyJwkInput {
    pub key_oid: KeyOid,
    pub algorithm: JwkAlgorithm,
    pub jwk: PublicJwk,
}

/// A successor key, its secret sealed for the OID it is stored under. A
/// successor of a signing key publishes exactly the algorithms its
/// predecessor publishes.
pub struct RotationMaterial {
    pub oid: KeyOid,
    pub data: Sealed<KeyData>,
    pub jwks: Vec<GeneratedKeyJwk>,
}

/// A new, independent key, its secret sealed for `oid`. Its JWK bindings
/// receive their `kid` on insert.
pub struct CreateKeyTransaction {
    pub authority: ManagementAuthority,
    pub oid: KeyOid,
    pub data: Sealed<KeyData>,
    pub jwks: Vec<GeneratedKeyJwk>,
    pub set_as_default: Option<JwaSigningAlgorithm>,
    pub now: Timestamp,
}

pub struct RotateKeyTransaction {
    pub authority: ManagementAuthority,
    pub key_oid: KeyOid,
    pub material: RotationMaterial,
    /// Also revoke the predecessor in the same transaction, for a key that
    /// must stop verifying or decrypting immediately.
    pub revoke_previous: bool,
    pub now: Timestamp,
}

pub struct RevokeKeyTransaction {
    pub authority: ManagementAuthority,
    pub key_oid: KeyOid,
    pub now: Timestamp,
}

pub struct SetDefaultSigningAlgorithmTransaction {
    pub authority: ManagementAuthority,
    pub algorithm: JwaSigningAlgorithm,
    pub now: Timestamp,
}

/// The rotated key and its successor.
#[derive(Debug, Clone)]
pub struct KeyRotationResult {
    pub previous: KeyDescriptor,
    pub successor: KeyDescriptor,
}

#[derive(Debug, Error)]
pub enum KeyRepositoryError {
    #[error("key storage failed")]
    Storage(#[source] Box<dyn StdError + Send + Sync>),

    #[error("management authorization failed")]
    Authorization(#[source] ManagementAuthorizationError),

    #[error("security audit write failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("no recoverable authorization administrator would remain")]
    LastRecoverableAdministrator,

    #[error("key not found")]
    NotFound,

    #[error("key is not in use")]
    NotActive,

    #[error("the last active key of its use cannot be revoked")]
    LastActiveKey,

    #[error("key already revoked")]
    AlreadyRevoked,

    #[error("invalid key type: {0}")]
    InvalidKeyType(String),

    #[error("certificate can only be attached to asymmetric keys")]
    CertificateRequiresAsymmetricKey,

    #[error("invalid public jwk: {0}")]
    InvalidPublicJwk(String),

    #[error("unsupported JWK signing algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("no active signing key exists for {0}")]
    NoActiveKeyForAlgorithm(JwaSigningAlgorithm),

    #[error("last active signing key for default signing algorithm {0} cannot be revoked")]
    DefaultSigningAlgorithmLastKey(JwaSigningAlgorithm),
}

#[async_trait]
pub trait KeyRepository: Send + Sync {
    /// The key with its material. Read on every token verification, so it does
    /// not load the published bindings: `key_use` cannot tell a request
    /// encryption key from a signing key here. Use [`Self::find`] for that.
    async fn find_by_oid(
        &self,
        oid: KeyOid,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    /// Lists unrevoked, unexpired asymmetric keys, newest first. As with
    /// [`Self::find_by_oid`], only their bindings tell what each one may do.
    async fn list_active_asymmetric(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    /// Lists unrevoked symmetric keys of every use, including expired keys
    /// retained to decrypt payloads and convert pseudonyms made before their
    /// lifetime ended.
    async fn list_unrevoked_symmetric(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    /// Stores a key whose secret is sealed for `oid`.
    async fn create(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        expires_at: Option<Timestamp>,
    ) -> Result<Stored<KeyWithMaterial>, KeyRepositoryError>;

    /// Stores a key Identity makes for itself, recorded as its own action,
    /// unless an unrevoked key of the same symmetric use exists. Returns
    /// whether the key was stored.
    async fn create_symmetric_if_absent(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError>;

    async fn update_certificate_by_oid(
        &self,
        oid: KeyOid,
        certificate_pem: &str,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    async fn revoke_by_oid(
        &self,
        oid: KeyOid,
        revoked_at: Timestamp,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    async fn create_jwk_batch(
        &self,
        inputs: Vec<CreateKeyJwkInput>,
    ) -> Result<Vec<KeyJwk>, KeyRepositoryError>;

    async fn list_active_jwks(&self) -> Result<Vec<KeyJwk>, KeyRepositoryError>;

    async fn find_active_jwk_by_key_oid_and_algorithm(
        &self,
        key_oid: KeyOid,
        algorithm: JwaSigningAlgorithm,
    ) -> Result<Option<KeyJwk>, KeyRepositoryError>;

    async fn delete_jwks_by_key_oid(&self, key_oid: KeyOid) -> Result<(), KeyRepositoryError>;

    async fn count(&self, filter: KeyFilter, now: Timestamp) -> Result<u64, KeyRepositoryError>;

    async fn list(&self, query: KeyQuery) -> Result<KeyPageData, KeyRepositoryError>;

    async fn find(&self, oid: KeyOid) -> Result<Option<KeyDescriptor>, KeyRepositoryError>;

    async fn create_managed(
        &self,
        transaction: CreateKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError>;

    async fn rotate(
        &self,
        transaction: RotateKeyTransaction,
    ) -> Result<KeyRotationResult, KeyRepositoryError>;

    async fn revoke_managed(
        &self,
        transaction: RevokeKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError>;

    async fn set_default_signing_algorithm(
        &self,
        transaction: SetDefaultSigningAlgorithmTransaction,
    ) -> Result<JwaSigningAlgorithm, KeyRepositoryError>;

    async fn list_due_for_rotation(
        &self,
        now: Timestamp,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;

    /// Inserts the successor, its JWK bindings and marks the predecessor in
    /// one transaction. A competing instance returns false after rechecking.
    async fn rotate_if_due(
        &self,
        previous_oid: KeyOid,
        material: RotationMaterial,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError>;
}
