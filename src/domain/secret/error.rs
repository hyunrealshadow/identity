use thiserror::Error;

/// Why a secret could not be sealed or opened. Carries no secret material,
/// owner identity or key identifier, so it is safe to log and to map.
#[derive(Debug, Clone, Copy, Error, PartialEq, Eq)]
pub enum SecretError {
    /// The referenced secret does not exist.
    #[error("secret not found")]
    NotFound,
    /// The secret belongs to another owner or purpose than expected.
    #[error("secret owner mismatch")]
    OwnerMismatch,
    /// The key encryption key that wrapped the secret is not configured.
    #[error("key encryption key unavailable")]
    KeyUnavailable,
    /// The stored envelope is malformed or fails authentication.
    #[error("secret is corrupt")]
    Corrupt,
    /// The stored envelope uses a scheme this version does not know.
    #[error("unsupported secret scheme")]
    UnsupportedScheme,
    /// The system random source failed; nothing was sealed.
    #[error("random source unavailable")]
    RandomUnavailable,
    /// Encryption failed; nothing was sealed.
    #[error("secret encryption failed")]
    EncryptionFailed,
}

impl SecretError {
    /// A bounded reason for diagnostics.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotFound => "secret_missing",
            Self::OwnerMismatch => "secret_owner_mismatch",
            Self::KeyUnavailable => "key_encryption_key_unavailable",
            Self::Corrupt => "secret_corrupt",
            Self::UnsupportedScheme => "secret_scheme_unsupported",
            Self::RandomUnavailable | Self::EncryptionFailed => "secret_unavailable",
        }
    }
}
