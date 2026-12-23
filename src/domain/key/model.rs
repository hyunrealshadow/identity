use std::str::FromStr;

use jiff::{SignedDuration, Timestamp};
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use thiserror::Error;

pub use super::algorithm::AsymmetricKeyAlgorithm;
use super::jwk::JwkAlgorithm;
pub use super::material::{AsymmetricKeyData, KeyData, SymmetricKeyData};
use crate::global_id::{GlobalId, kind};

pub type KeyOid = GlobalId<kind::Key>;
pub type KeyJwkOid = GlobalId<kind::KeyJwk>;

pub const KEY_LIFETIME: SignedDuration = SignedDuration::from_hours(24 * 90);
pub const KEY_ROTATION_AGE: SignedDuration = SignedDuration::from_hours(24 * 60);

#[derive(Debug, Error)]
#[error("unknown key type: {value}")]
pub struct ParseKeyTypeError {
    value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum KeyType {
    Asymmetric,
    Symmetric,
}

impl FromStr for KeyType {
    type Err = ParseKeyTypeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == value)
            .ok_or_else(|| ParseKeyTypeError {
                value: value.to_owned(),
            })
    }
}

/// What a key is used for. A key serves one use only: signing and request
/// encryption both take asymmetric keys, but never the same one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyUse {
    /// Signs tokens.
    Signing,
    /// Decrypts Request Objects that clients encrypt to this instance.
    RequestEncryption,
    /// Protects data at rest and in transit between requests.
    DataProtection,
    /// Computes the pseudonyms that stand in for identifiers in telemetry.
    Pseudonymization,
}

impl KeyUse {
    #[must_use]
    pub const fn key_type(self) -> KeyType {
        match self {
            Self::Signing | Self::RequestEncryption => KeyType::Asymmetric,
            Self::DataProtection | Self::Pseudonymization => KeyType::Symmetric,
        }
    }

    /// The use of an asymmetric key, told by what it publishes: one that
    /// publishes encryption bindings and no signing binding decrypts requests.
    /// A symmetric key's use follows from its algorithm instead, see
    /// [`SymmetricKeyAlgorithm::key_use`](super::SymmetricKeyAlgorithm::key_use).
    #[must_use]
    pub fn of_published(published: &[JwkAlgorithm]) -> Self {
        if !published.is_empty()
            && published
                .iter()
                .all(|algorithm| matches!(algorithm, JwkAlgorithm::Encryption(_)))
        {
            Self::RequestEncryption
        } else {
            Self::Signing
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStatus {
    /// Used for new signatures, new encryption or new pseudonyms.
    Active,
    /// Replaced by a successor; still verifies or decrypts until it expires.
    Retired,
    Expired,
    Revoked,
}

impl KeyStatus {
    #[must_use]
    pub fn of(
        now: Timestamp,
        expires_at: Option<Timestamp>,
        rotated_at: Option<Timestamp>,
        revoked_at: Option<Timestamp>,
    ) -> Self {
        if revoked_at.is_some() {
            Self::Revoked
        } else if expires_at.is_some_and(|expires_at| expires_at <= now) {
            Self::Expired
        } else if rotated_at.is_some() {
            Self::Retired
        } else {
            Self::Active
        }
    }
}

/// Key metadata safe to show an operator; never carries private or symmetric material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescriptor {
    pub oid: KeyOid,
    pub key_type: KeyType,
    pub key_use: KeyUse,
    /// JWA names for asymmetric keys, the cipher or MAC of symmetric keys.
    pub algorithms: Vec<String>,
    /// `kid` values of an asymmetric key's published bindings.
    pub key_ids: Vec<String>,
    pub has_certificate: bool,
    pub rotated_from: Option<KeyOid>,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub rotated_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl KeyDescriptor {
    #[must_use]
    pub fn status(&self, now: Timestamp) -> KeyStatus {
        KeyStatus::of(now, self.expires_at, self.rotated_at, self.revoked_at)
    }
}

/// A key with its material. With the default `S` the secret is plaintext, for
/// runtime cryptography only; see [`super::material::Stored<KeyWithMaterial>`] for a key as
/// read from storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyWithMaterial<S = String> {
    pub descriptor: KeyDescriptor,
    pub data: KeyData<S>,
}
