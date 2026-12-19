use std::{fmt, str::FromStr};

use jiff::Timestamp;
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use thiserror::Error;
use url::Url;

use super::model::ClientOid;
use crate::{
    global_id::{GlobalId, kind},
    key::PublicJwk,
    secret::{HoldsSecret, Sealed, SecretPurpose, Stored},
};

pub type ClientCredentialOid = GlobalId<kind::ClientCredential>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Display, AsRefStr, EnumIter)]
#[strum(serialize_all = "snake_case")]
pub enum ClientCredentialType {
    ClientSecret,
    ClientPublicKey,
    ClientJsonWebKeySet,
}

pub type OpenIdConnectCredentialType = ClientCredentialType;

#[derive(Debug, Error)]
#[error("unknown credential type: {value}")]
pub struct ParseClientCredentialTypeError {
    value: String,
}

impl FromStr for ClientCredentialType {
    type Err = ParseClientCredentialTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::iter()
            .find(|variant| variant.as_ref() == s)
            .ok_or_else(|| ParseClientCredentialTypeError {
                value: s.to_string(),
            })
    }
}

/// A client credential's data, holding a shared secret as `S`: the plaintext
/// while in use, sealed on its way to storage and held sealed once read back.
/// Keys carry no secret.
#[derive(Clone, PartialEq, Eq)]
pub enum ClientCredentialData<S = String> {
    ClientSecret {
        secret: S,
    },
    ClientPublicKey {
        public_key: String,
        jwk: Option<PublicJwk>,
    },
    ClientJsonWebKeySet {
        jwks_uri: Url,
        last_updated: Timestamp,
        expires_at: Timestamp,
        public_keys: Vec<String>,
        jwks: Vec<PublicJwk>,
    },
}

impl<S> ClientCredentialData<S> {
    #[must_use]
    pub const fn kind(&self) -> ClientCredentialType {
        match self {
            Self::ClientSecret { .. } => ClientCredentialType::ClientSecret,
            Self::ClientPublicKey { .. } => ClientCredentialType::ClientPublicKey,
            Self::ClientJsonWebKeySet { .. } => ClientCredentialType::ClientJsonWebKeySet,
        }
    }
}

impl ClientCredentialData {
    /// Identifies the credential without revealing it: the last four
    /// characters of a secret (none for a secret too short to reveal part of
    /// it), a key's ID or algorithm, or a JWKS URI.
    #[must_use]
    pub fn hint(&self) -> String {
        match self {
            Self::ClientSecret { secret } => {
                let count = secret.chars().count();
                if count > 4 {
                    secret.chars().skip(count - 4).collect()
                } else {
                    String::new()
                }
            }
            Self::ClientPublicKey { jwk, .. } => jwk
                .as_ref()
                .and_then(|value| value.key_id().or_else(|| value.algorithm()))
                .unwrap_or("client_public_key")
                .to_owned(),
            Self::ClientJsonWebKeySet { jwks_uri, .. } => jwks_uri.to_string(),
        }
    }
}

impl<S> HoldsSecret<S> for ClientCredentialData<S> {
    type Holding<T> = ClientCredentialData<T>;

    fn try_map_secrets<T, E>(
        self,
        mut map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<ClientCredentialData<T>, E> {
        Ok(match self {
            Self::ClientSecret { secret } => ClientCredentialData::ClientSecret {
                secret: map(SecretPurpose::ClientSecret, secret)?,
            },
            Self::ClientPublicKey { public_key, jwk } => {
                ClientCredentialData::ClientPublicKey { public_key, jwk }
            }
            Self::ClientJsonWebKeySet {
                jwks_uri,
                last_updated,
                expires_at,
                public_keys,
                jwks,
            } => ClientCredentialData::ClientJsonWebKeySet {
                jwks_uri,
                last_updated,
                expires_at,
                public_keys,
                jwks,
            },
        })
    }
}

impl<S> fmt::Debug for ClientCredentialData<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientSecret { .. } => f
                .debug_struct("ClientSecret")
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::ClientPublicKey { public_key, jwk } => f
                .debug_struct("ClientPublicKey")
                .field("public_key", public_key)
                .field("jwk", jwk)
                .finish(),
            Self::ClientJsonWebKeySet {
                jwks_uri,
                last_updated,
                expires_at,
                public_keys,
                jwks,
            } => f
                .debug_struct("ClientJsonWebKeySet")
                .field("jwks_uri", jwks_uri)
                .field("last_updated", last_updated)
                .field("expires_at", expires_at)
                .field("public_keys", public_keys)
                .field("jwks", jwks)
                .finish(),
        }
    }
}

/// A credential on its way to storage: its secret, if any, sealed for `oid`,
/// and the hint taken from it before sealing.
#[derive(Debug, Clone)]
pub struct NewClientCredential {
    pub oid: ClientCredentialOid,
    pub data: Sealed<ClientCredentialData>,
    pub hint: String,
}

/// Metadata-only projection of a client credential; never carries secrets or
/// raw key payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCredentialSummary {
    pub oid: ClientCredentialOid,
    pub client_oid: ClientOid,
    pub kind: ClientCredentialType,
    /// Identifies the credential without revealing it: the last characters of
    /// a secret, a key's SHA-256 thumbprint, or a JWKS URI.
    pub hint: String,
    /// `None` for a JWKS URI, whose keys refresh from the URI.
    pub expires_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

/// Full credential aggregate carrying secret/key data for runtime verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCredentialRecord {
    pub summary: ClientCredentialSummary,
    /// Opened for `summary.oid`.
    pub data: Stored<ClientCredentialData>,
}

#[cfg(test)]
mod tests {
    use super::ClientCredentialData;

    #[test]
    fn a_secret_hint_is_its_last_four_characters_and_none_when_shorter() {
        let hint = |secret: &str| {
            ClientCredentialData::ClientSecret {
                secret: secret.to_owned(),
            }
            .hint()
        };
        assert_eq!(hint("long-secret-valüe"), "alüe");
        assert_eq!(hint("abcd"), "");
    }

    #[test]
    fn debug_redacts_client_secret() {
        let data = ClientCredentialData::ClientSecret {
            secret: "super-secret-client-secret".to_owned(),
        };
        assert!(!format!("{data:?}").contains("super-secret-client-secret"));
        assert!(format!("{data:?}").contains("[REDACTED]"));
    }
}
