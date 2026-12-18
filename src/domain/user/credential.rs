use std::{fmt, str::FromStr};

use strum::{AsRefStr, Display};

use crate::{
    global_id::{GlobalId, kind},
    secret::{HoldsSecret, SecretPurpose, Stored},
};

pub type UserCredentialOid = GlobalId<kind::UserCredential>;
pub type PasskeyOid = GlobalId<kind::Passkey>;

/// Maximum number of active Passkeys registered to one account.
pub const MAX_PASSKEYS_PER_USER: usize = 5;

/// Maximum length in Unicode scalar values of a Passkey's display name.
pub const MAX_PASSKEY_NAME_CHARS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Display, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum CredentialType {
    Password,
    Otp,
    RecoveryCode,
    Passkey,
    /// A code or link emailed for one sign-in. Never stored as a credential.
    EmailOtp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid credential type")]
pub struct ParseCredentialTypeError;

impl CredentialType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Otp => "otp",
            Self::RecoveryCode => "recovery_code",
            Self::Passkey => "passkey",
            Self::EmailOtp => "email_otp",
        }
    }

    /// Whether the method can follow a first factor.
    #[must_use]
    pub const fn is_second_factor(self) -> bool {
        matches!(self, Self::Otp | Self::RecoveryCode | Self::Passkey)
    }
}

impl FromStr for CredentialType {
    type Err = ParseCredentialTypeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "password" => Ok(Self::Password),
            "otp" => Ok(Self::Otp),
            "recovery_code" => Ok(Self::RecoveryCode),
            "passkey" => Ok(Self::Passkey),
            "email_otp" => Ok(Self::EmailOtp),
            _ => Err(ParseCredentialTypeError),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Variant {
    Argon2id,
    Argon2i,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Version {
    Argon2013,
    Argon2010,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argon2Options {
    pub variant: Argon2Variant,
    pub version: Argon2Version,
    pub time_cost: u32,
    pub memory_cost: u32,
    pub parallelism: u32,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Argon2Password {
    pub hash: String,
    pub salt: String,
    pub options: Argon2Options,
}

impl fmt::Debug for Argon2Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Argon2Password")
            .field("hash", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("options", &self.options)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Password {
    Argon2(Argon2Password),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Display, AsRefStr)]
#[strum(serialize_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    #[default]
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid OTP algorithm")]
pub struct ParseOtpAlgorithmError;

impl FromStr for OtpAlgorithm {
    type Err = ParseOtpAlgorithmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(ParseOtpAlgorithmError),
        }
    }
}

/// A TOTP authenticator. `S` is how its seed is held: the base32 seed itself
/// while it is generated or verified, sealed for storage, and the stored
/// secret it references once read back.
#[derive(Clone, PartialEq, Eq)]
pub struct OtpCredentialData<S = String> {
    pub secret: S,
    pub digits: u8,
    pub period: u32,
    pub algorithm: OtpAlgorithm,
    /// Highest TOTP time-step successfully consumed by the verifier.
    pub last_used_counter: Option<u64>,
}

impl<S> HoldsSecret<S> for OtpCredentialData<S> {
    type Holding<T> = OtpCredentialData<T>;

    fn try_map_secrets<T, E>(
        self,
        mut map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<OtpCredentialData<T>, E> {
        Ok(OtpCredentialData {
            secret: map(SecretPurpose::OtpSeed, self.secret)?,
            digits: self.digits,
            period: self.period,
            algorithm: self.algorithm,
            last_used_counter: self.last_used_counter,
        })
    }
}

impl<S> fmt::Debug for OtpCredentialData<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtpCredentialData")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .field("last_used_counter", &self.last_used_counter)
            .finish()
    }
}

/// A stored recovery code: the code under a salted Argon2id hash, the
/// password hashing scheme NIST SP 800-63B §3.1.2.2 requires for look-up
/// secrets with less than 112 bits of entropy. `Password` redacts itself in
/// debug output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCodeCredentialData {
    pub secret: Password,
}

impl RecoveryCodeCredentialData {
    /// Whether both are the same stored code: the same salt and hash, as a
    /// prepared batch is compared with the batch already installed.
    #[must_use]
    pub fn is_same_stored_code(&self, other: &Self) -> bool {
        match (&self.secret, &other.secret) {
            (Password::Argon2(left), Password::Argon2(right)) => {
                left.salt == right.salt && left.hash == right.hash
            }
        }
    }
}

/// Canonical unpadded base64url WebAuthn credential ID, unique across accounts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PasskeyCredentialId(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid passkey credential id")]
pub struct InvalidPasskeyCredentialId;

impl PasskeyCredentialId {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidPasskeyCredentialId> {
        let value = value.into();
        if value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(InvalidPasskeyCredentialId);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for PasskeyCredentialId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Trimmed non-empty display name for a Passkey (1..=100 chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PasskeyName(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid passkey name")]
pub struct InvalidPasskeyName;

impl PasskeyName {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidPasskeyName> {
        let trimmed = value.into().trim().to_owned();
        let len = trimmed.chars().count();
        if len == 0 || len > MAX_PASSKEY_NAME_CHARS {
            return Err(InvalidPasskeyName);
        }
        Ok(Self(trimmed))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for PasskeyName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Opaque Passkey verifier payload; only the WebAuthn adapter and persistence
/// codec interpret its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaquePasskeyKey(Box<[u8]>);

impl OpaquePasskeyKey {
    #[must_use]
    pub fn new(bytes: impl Into<Box<[u8]>>) -> Self {
        Self(bytes.into())
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_bytes(self) -> Box<[u8]> {
        self.0
    }
}

impl fmt::Debug for OpaquePasskeyKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OpaquePasskeyKey([REDACTED])")
    }
}

/// Passkey metadata without verifier key material, safe for list/management queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    pub oid: PasskeyOid,
    pub credential_id: PasskeyCredentialId,
    pub name: PasskeyName,
}

/// Complete Passkey record including opaque verifier key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRecord {
    pub summary: PasskeySummary,
    pub key: OpaquePasskeyKey,
}

/// Persisted data for one account's Passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCredentialData {
    pub name: PasskeyName,
    pub credential_id: PasskeyCredentialId,
    pub key: OpaquePasskeyKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCredential {
    pub oid: UserCredentialOid,
    pub r#type: CredentialType,
    pub data: CredentialData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialData {
    Password(Password),
    Otp(Stored<OtpCredentialData>),
    RecoveryCode(RecoveryCodeCredentialData),
    Passkey(PasskeyCredentialData),
}

impl CredentialData {
    #[must_use]
    pub const fn credential_type(&self) -> CredentialType {
        match self {
            Self::Password(_) => CredentialType::Password,
            Self::Otp(_) => CredentialType::Otp,
            Self::RecoveryCode(_) => CredentialType::RecoveryCode,
            Self::Passkey(_) => CredentialType::Passkey,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, CredentialData,
        OpaquePasskeyKey, OtpAlgorithm, OtpCredentialData, PasskeyCredentialId, PasskeyName,
        PasskeyOid, PasskeyRecord, PasskeySummary, Password, RecoveryCodeCredentialData,
    };
    use uuid::Uuid;

    #[test]
    fn debug_output_never_carries_secret_material() {
        let passkey_oid = PasskeyOid::from_uuid(Uuid::nil());
        let otp = format!(
            "{:?}",
            OtpCredentialData {
                secret: "TOTP-SECRET-MATERIAL".to_owned(),
                digits: 6,
                period: 30,
                algorithm: OtpAlgorithm::Sha256,
                last_used_counter: Some(7),
            }
        );
        assert!(!otp.contains("MATERIAL"), "{otp}");
        assert!(otp.contains("[REDACTED]"), "{otp}");

        let credentials = [
            CredentialData::Password(Password::Argon2(Argon2Password {
                hash: "PASSWORD-HASH-MATERIAL".to_owned(),
                salt: "PASSWORD-SALT-MATERIAL".to_owned(),
                options: Argon2Options {
                    variant: Argon2Variant::Argon2id,
                    version: Argon2Version::Argon2013,
                    time_cost: 2,
                    memory_cost: 19_456,
                    parallelism: 1,
                },
            })),
            CredentialData::RecoveryCode(RecoveryCodeCredentialData {
                secret: Password::Argon2(Argon2Password {
                    hash: "RECOVERY-HASH-MATERIAL".to_owned(),
                    salt: "RECOVERY-SALT-MATERIAL".to_owned(),
                    options: Argon2Options {
                        variant: Argon2Variant::Argon2id,
                        version: Argon2Version::Argon2013,
                        time_cost: 2,
                        memory_cost: 19_456,
                        parallelism: 1,
                    },
                }),
            }),
        ];

        for credential in credentials {
            let rendered = format!("{credential:?}");
            assert!(!rendered.contains("MATERIAL"), "{rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }

        let passkey = PasskeyRecord {
            summary: PasskeySummary {
                oid: passkey_oid,
                credential_id: PasskeyCredentialId::new("test-key").unwrap(),
                name: PasskeyName::new("Laptop").unwrap(),
            },
            key: OpaquePasskeyKey::new(b"PASSKEY-SECRET-KEY-MATERIAL".as_slice()),
        };
        let rendered = format!("{passkey:?}");
        assert!(!rendered.contains("MATERIAL"), "{rendered}");
        assert!(
            rendered.contains("OpaquePasskeyKey([REDACTED])"),
            "{rendered}"
        );
    }

    #[test]
    fn passkey_value_objects_validate_bounds() {
        assert_eq!(
            PasskeyName::new("  Security Key  ").unwrap().as_str(),
            "Security Key"
        );
        assert!(PasskeyName::new("   ").is_err());
        assert!(PasskeyName::new("a".repeat(101)).is_err());

        assert_eq!(
            PasskeyCredentialId::new("abc_123-XYZ").unwrap().as_str(),
            "abc_123-XYZ"
        );
        assert!(PasskeyCredentialId::new("").is_err());
        assert!(PasskeyCredentialId::new("abc=").is_err());
        assert!(PasskeyCredentialId::new("abc+def").is_err());
    }
}
