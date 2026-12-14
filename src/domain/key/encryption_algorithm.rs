use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwaEncryptionAlgorithm {
    RsaOaep,
    RsaOaep256,
    RsaOaep384,
    RsaOaep512,
    EcdhEs,
    EcdhEsA128Kw,
    EcdhEsA192Kw,
    EcdhEsA256Kw,
    A128Kw,
    A192Kw,
    A256Kw,
    Dir,
    Hpke9,
    Hpke9Ke,
    Hpke12,
    Hpke12Ke,
    Hpke13,
    Hpke13Ke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid JWA encryption algorithm")]
pub struct ParseJwaEncryptionAlgorithmError;

impl fmt::Display for JwaEncryptionAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for JwaEncryptionAlgorithm {
    type Err = ParseJwaEncryptionAlgorithmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "RSA-OAEP" => Ok(Self::RsaOaep),
            "RSA-OAEP-256" => Ok(Self::RsaOaep256),
            "RSA-OAEP-384" => Ok(Self::RsaOaep384),
            "RSA-OAEP-512" => Ok(Self::RsaOaep512),
            "ECDH-ES" => Ok(Self::EcdhEs),
            "ECDH-ES+A128KW" => Ok(Self::EcdhEsA128Kw),
            "ECDH-ES+A192KW" => Ok(Self::EcdhEsA192Kw),
            "ECDH-ES+A256KW" => Ok(Self::EcdhEsA256Kw),
            "A128KW" => Ok(Self::A128Kw),
            "A192KW" => Ok(Self::A192Kw),
            "A256KW" => Ok(Self::A256Kw),
            "dir" => Ok(Self::Dir),
            "HPKE-9" => Ok(Self::Hpke9),
            "HPKE-9-KE" => Ok(Self::Hpke9Ke),
            "HPKE-12" => Ok(Self::Hpke12),
            "HPKE-12-KE" => Ok(Self::Hpke12Ke),
            "HPKE-13" => Ok(Self::Hpke13),
            "HPKE-13-KE" => Ok(Self::Hpke13Ke),
            _ => Err(ParseJwaEncryptionAlgorithmError),
        }
    }
}

impl JwaEncryptionAlgorithm {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::RsaOaep => "RSA-OAEP",
            Self::RsaOaep256 => "RSA-OAEP-256",
            Self::RsaOaep384 => "RSA-OAEP-384",
            Self::RsaOaep512 => "RSA-OAEP-512",
            Self::EcdhEs => "ECDH-ES",
            Self::EcdhEsA128Kw => "ECDH-ES+A128KW",
            Self::EcdhEsA192Kw => "ECDH-ES+A192KW",
            Self::EcdhEsA256Kw => "ECDH-ES+A256KW",
            Self::A128Kw => "A128KW",
            Self::A192Kw => "A192KW",
            Self::A256Kw => "A256KW",
            Self::Dir => "dir",
            Self::Hpke9 => "HPKE-9",
            Self::Hpke9Ke => "HPKE-9-KE",
            Self::Hpke12 => "HPKE-12",
            Self::Hpke12Ke => "HPKE-12-KE",
            Self::Hpke13 => "HPKE-13",
            Self::Hpke13Ke => "HPKE-13-KE",
        }
    }

    #[must_use]
    pub const fn is_hpke_integrated(self) -> bool {
        matches!(self, Self::Hpke9 | Self::Hpke12 | Self::Hpke13)
    }

    #[must_use]
    pub const fn is_hpke_key_encryption(self) -> bool {
        matches!(self, Self::Hpke9Ke | Self::Hpke12Ke | Self::Hpke13Ke)
    }

    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        self.is_hpke_integrated() || self.is_hpke_key_encryption()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JweContentEncryption {
    A128CbcHs256,
    A192CbcHs384,
    A256CbcHs512,
    A128Gcm,
    A192Gcm,
    A256Gcm,
    /// `draft-ietf-jose-hpke-encrypt` Integrated Encryption (`"enc": "int"`).
    Int,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid JWE content encryption algorithm")]
pub struct ParseJweContentEncryptionError;

impl JweContentEncryption {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::A128CbcHs256 => "A128CBC-HS256",
            Self::A192CbcHs384 => "A192CBC-HS384",
            Self::A256CbcHs512 => "A256CBC-HS512",
            Self::A128Gcm => "A128GCM",
            Self::A192Gcm => "A192GCM",
            Self::A256Gcm => "A256GCM",
            Self::Int => "int",
        }
    }

    #[must_use]
    pub const fn is_integrated(self) -> bool {
        matches!(self, Self::Int)
    }
}

impl fmt::Display for JweContentEncryption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for JweContentEncryption {
    type Err = ParseJweContentEncryptionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "A128CBC-HS256" => Ok(Self::A128CbcHs256),
            "A192CBC-HS384" => Ok(Self::A192CbcHs384),
            "A256CBC-HS512" => Ok(Self::A256CbcHs512),
            "A128GCM" => Ok(Self::A128Gcm),
            "A192GCM" => Ok(Self::A192Gcm),
            "A256GCM" => Ok(Self::A256Gcm),
            "int" => Ok(Self::Int),
            _ => Err(ParseJweContentEncryptionError),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{JwaEncryptionAlgorithm, JweContentEncryption};

    #[test]
    fn pq_hpke_algorithms_round_trip_and_classify_correctly() {
        for (wire, expected, integrated) in [
            ("HPKE-9", JwaEncryptionAlgorithm::Hpke9, true),
            ("HPKE-9-KE", JwaEncryptionAlgorithm::Hpke9Ke, false),
            ("HPKE-12", JwaEncryptionAlgorithm::Hpke12, true),
            ("HPKE-12-KE", JwaEncryptionAlgorithm::Hpke12Ke, false),
            ("HPKE-13", JwaEncryptionAlgorithm::Hpke13, true),
            ("HPKE-13-KE", JwaEncryptionAlgorithm::Hpke13Ke, false),
        ] {
            let parsed: JwaEncryptionAlgorithm = wire.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.as_str(), wire);
            assert!(parsed.is_post_quantum());
            assert_eq!(parsed.is_hpke_integrated(), integrated);
            assert_eq!(parsed.is_hpke_key_encryption(), !integrated);
        }

        assert!(!JwaEncryptionAlgorithm::RsaOaep256.is_post_quantum());
        assert_eq!(
            "int".parse::<JweContentEncryption>().unwrap(),
            JweContentEncryption::Int
        );
        assert_eq!(JweContentEncryption::Int.as_str(), "int");
        assert!(JweContentEncryption::Int.is_integrated());
        assert!(!JweContentEncryption::A256Gcm.is_integrated());
    }
}
