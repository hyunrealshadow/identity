use std::{fmt, str::FromStr};

use jiff::Timestamp;
use strum::{AsRefStr, Display, EnumIter, IntoEnumIterator};
use thiserror::Error;
use url::Url;

use super::model::ClientOid;
use crate::{
    global_id::{GlobalId, kind},
    key::PublicJwk,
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

#[derive(Clone, PartialEq, Eq)]
pub enum ClientCredentialData {
    ClientSecret {
        secret: String,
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

impl fmt::Debug for ClientCredentialData {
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
    pub data: ClientCredentialData,
}

#[cfg(test)]
mod tests {
    use super::ClientCredentialData;

    #[test]
    fn debug_redacts_client_secret() {
        let data = ClientCredentialData::ClientSecret {
            secret: "super-secret-client-secret".to_owned(),
        };
        assert!(!format!("{data:?}").contains("super-secret-client-secret"));
        assert!(format!("{data:?}").contains("[REDACTED]"));
    }
}
