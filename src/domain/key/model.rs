use std::str::FromStr;

use jiff::{SignedDuration, Timestamp};
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use thiserror::Error;

pub use super::algorithm::AsymmetricKeyAlgorithm;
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

/// What a key is used for. Asymmetric keys sign tokens; symmetric keys
/// protect data at rest and in transit between requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyUse {
    Signing,
    Encryption,
}

impl KeyUse {
    #[must_use]
    pub const fn key_type(self) -> KeyType {
        match self {
            Self::Signing => KeyType::Asymmetric,
            Self::Encryption => KeyType::Symmetric,
        }
    }

    #[must_use]
    pub const fn from_key_type(value: &KeyType) -> Self {
        match value {
            KeyType::Asymmetric => Self::Signing,
            KeyType::Symmetric => Self::Encryption,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStatus {
    /// Used for new signatures or new encryption.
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
    /// JWA names for signing keys, the cipher for encryption keys.
    pub algorithms: Vec<String>,
    /// Published `kid` values of a signing key.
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

/// Full key aggregate carrying secret/private material for internal runtime crypto
/// and rotation successor generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyWithMaterial {
    pub descriptor: KeyDescriptor,
    pub data: KeyData,
}
