use std::{fmt, str::FromStr};

use strum::{AsRefStr, EnumIter, IntoEnumIterator};
use thiserror::Error;
use uuid::Uuid;

/// Identifies one stored secret. Owners keep it in place of the plaintext;
/// it is internal and never leaves the instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretRef(Uuid);

impl SecretRef {
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    #[must_use]
    pub const fn from_uuid(value: Uuid) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SecretRef({})", self.0)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("unknown secret {kind}: {value}")]
pub struct ParseSecretFieldError {
    kind: &'static str,
    value: String,
}

/// The kind of record that owns a secret. Stored as its stable string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum SecretOwnerKind {
    Key,
    UserCredential,
    ClientCredential,
    Setting,
}

impl FromStr for SecretOwnerKind {
    type Err = ParseSecretFieldError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == value)
            .ok_or_else(|| ParseSecretFieldError {
                kind: "owner kind",
                value: value.to_owned(),
            })
    }
}

/// What a secret is for. Each purpose belongs to exactly one owner kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum SecretPurpose {
    /// The private half of a signing or request encryption key.
    KeyPrivate,
    /// A data protection master key.
    KeySymmetric,
    /// A TOTP seed.
    OtpSeed,
    /// A client's shared secret.
    ClientSecret,
    SmtpPassword,
    SmtpOauthClientSecret,
    SmtpOauthRefreshToken,
}

impl SecretPurpose {
    /// The only owner kind that may hold a secret for this purpose.
    #[must_use]
    pub const fn owner_kind(self) -> SecretOwnerKind {
        match self {
            Self::KeyPrivate | Self::KeySymmetric => SecretOwnerKind::Key,
            Self::OtpSeed => SecretOwnerKind::UserCredential,
            Self::ClientSecret => SecretOwnerKind::ClientCredential,
            Self::SmtpPassword | Self::SmtpOauthClientSecret | Self::SmtpOauthRefreshToken => {
                SecretOwnerKind::Setting
            }
        }
    }
    /// Who owns a secret for this purpose held by the record stored as
    /// `owner_oid`.
    #[must_use]
    pub const fn owner(self, owner_oid: Uuid) -> SecretOwner {
        SecretOwner::new(self.owner_kind(), owner_oid)
    }
}

impl FromStr for SecretPurpose {
    type Err = ParseSecretFieldError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == value)
            .ok_or_else(|| ParseSecretFieldError {
                kind: "purpose",
                value: value.to_owned(),
            })
    }
}

/// The record a secret belongs to: its kind and its own OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretOwner {
    pub kind: SecretOwnerKind,
    pub oid: Uuid,
}

impl SecretOwner {
    #[must_use]
    pub const fn new(kind: SecretOwnerKind, oid: Uuid) -> Self {
        Self { kind, oid }
    }
}

/// How a secret is encrypted. Stored as its stable string and bound into
/// both AADs, so a change of format is never mistaken for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, AsRefStr, EnumIter)]
pub enum SecretScheme {
    /// XChaCha20-Poly1305 content under a random DEK, the DEK wrapped by the
    /// key encryption key with XChaCha20-Poly1305.
    #[strum(serialize = "xchacha20poly1305-envelope-1")]
    XChaCha20Poly1305Envelope1,
}

impl SecretScheme {
    pub const CURRENT: Self = Self::XChaCha20Poly1305Envelope1;
}

impl FromStr for SecretScheme {
    type Err = ParseSecretFieldError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == value)
            .ok_or_else(|| ParseSecretFieldError {
                kind: "scheme",
                value: value.to_owned(),
            })
    }
}

pub const MAX_KEK_ID_LENGTH: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
#[error(
    "key encryption key id must be 1 to {MAX_KEK_ID_LENGTH} ASCII letters, digits, '.', '_' or '-'"
)]
pub struct InvalidKekId;

/// Names a key encryption key. Operators choose it; once used it must never
/// name a different key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KekId(String);

impl KekId {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidKekId> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= MAX_KEK_ID_LENGTH
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if valid {
            Ok(Self(value))
        } else {
            Err(InvalidKekId)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KekId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{KekId, SecretOwnerKind, SecretPurpose, SecretScheme};

    #[test]
    fn stored_names_parse_back_to_the_same_variant() {
        for purpose in <SecretPurpose as strum::IntoEnumIterator>::iter() {
            assert_eq!(purpose.as_ref().parse::<SecretPurpose>(), Ok(purpose));
        }
        for kind in <SecretOwnerKind as strum::IntoEnumIterator>::iter() {
            assert_eq!(kind.as_ref().parse::<SecretOwnerKind>(), Ok(kind));
        }
        assert_eq!(
            "xchacha20poly1305-envelope-1".parse::<SecretScheme>(),
            Ok(SecretScheme::XChaCha20Poly1305Envelope1)
        );
        assert!("smtp-password".parse::<SecretPurpose>().is_err());
    }

    #[test]
    fn kek_id_rejects_empty_long_and_unsafe_values() {
        assert!(KekId::new("2026-12_a.b").is_ok());
        assert!(KekId::new("").is_err());
        assert!(KekId::new("a".repeat(65)).is_err());
        assert!(KekId::new("key id").is_err());
        assert!(KekId::new("kéy").is_err());
    }
}
