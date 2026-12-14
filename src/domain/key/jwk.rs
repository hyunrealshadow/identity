use std::{fmt, str::FromStr};

use jiff::Timestamp;

use super::{JwaEncryptionAlgorithm, JwaSigningAlgorithm, KeyJwkOid, KeyOid};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwkAlgorithm {
    Signing(JwaSigningAlgorithm),
    Encryption(JwaEncryptionAlgorithm),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid JWK algorithm")]
pub struct ParseJwkAlgorithmError;

impl JwkAlgorithm {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signing(value) => value.as_str(),
            Self::Encryption(value) => value.as_str(),
        }
    }
}

impl fmt::Display for JwkAlgorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<JwaSigningAlgorithm> for JwkAlgorithm {
    fn from(value: JwaSigningAlgorithm) -> Self {
        Self::Signing(value)
    }
}

impl From<JwaEncryptionAlgorithm> for JwkAlgorithm {
    fn from(value: JwaEncryptionAlgorithm) -> Self {
        Self::Encryption(value)
    }
}

impl FromStr for JwkAlgorithm {
    type Err = ParseJwkAlgorithmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .parse::<JwaSigningAlgorithm>()
            .map(Self::Signing)
            .or_else(|_| {
                value
                    .parse::<JwaEncryptionAlgorithm>()
                    .map(Self::Encryption)
            })
            .map_err(|_| ParseJwkAlgorithmError)
    }
}

#[derive(Debug, Clone)]
pub struct KeyJwk {
    pub oid: KeyJwkOid,
    pub key_oid: KeyOid,
    pub algorithm: JwkAlgorithm,
    pub jwk: PublicJwk,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct GeneratedKeyJwk {
    pub algorithm: JwkAlgorithm,
    pub jwk: PublicJwk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicJwk {
    Rsa {
        key_use: Option<String>,
        alg: Option<String>,
        kid: Option<String>,
        n: String,
        e: String,
        x5c: Option<Vec<String>>,
        x5t: Option<String>,
        x5t_s256: Option<String>,
    },
    Ec {
        key_use: Option<String>,
        alg: Option<String>,
        kid: Option<String>,
        crv: String,
        x: String,
        y: String,
        x5c: Option<Vec<String>>,
        x5t: Option<String>,
        x5t_s256: Option<String>,
    },
    Okp {
        key_use: Option<String>,
        alg: Option<String>,
        kid: Option<String>,
        crv: String,
        x: String,
        x5c: Option<Vec<String>>,
        x5t: Option<String>,
        x5t_s256: Option<String>,
    },
    /// RFC 9964 Algorithm Key Pair (`kty: "AKP"`), used by ML-DSA.
    Akp {
        key_use: Option<String>,
        alg: String,
        kid: Option<String>,
        pub_key: String,
        x5c: Option<Vec<String>>,
        x5t: Option<String>,
        x5t_s256: Option<String>,
    },
}

impl PublicJwk {
    #[must_use]
    pub fn algorithm(&self) -> Option<&str> {
        match self {
            Self::Rsa { alg, .. } | Self::Ec { alg, .. } | Self::Okp { alg, .. } => alg.as_deref(),
            Self::Akp { alg, .. } => Some(alg.as_str()),
        }
    }

    #[must_use]
    pub fn key_id(&self) -> Option<&str> {
        match self {
            Self::Rsa { kid, .. }
            | Self::Ec { kid, .. }
            | Self::Okp { kid, .. }
            | Self::Akp { kid, .. } => kid.as_deref(),
        }
    }

    pub fn set_key_id(&mut self, value: impl Into<String>) {
        let value = Some(value.into());
        match self {
            Self::Rsa { kid, .. }
            | Self::Ec { kid, .. }
            | Self::Okp { kid, .. }
            | Self::Akp { kid, .. } => *kid = value,
        }
    }
}
