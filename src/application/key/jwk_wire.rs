use identity_domain::key::PublicJwk;
use serde::{Deserialize, Serialize};

/// Canonical JSON wire representation for RFC 7517 public JWKs.
///
/// Shared across `application`, `infrastructure` (`key_jwk.jwk` JSONB), and
/// `web` (`/.well-known/keys` JWKS response) so the domain `PublicJwk` stays
/// free of `serde` attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum PublicJwkWire {
    #[serde(rename = "RSA")]
    Rsa {
        #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
        key_use: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alg: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
        n: String,
        e: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        x5c: Option<Vec<String>>,
        #[serde(rename = "x5t", skip_serializing_if = "Option::is_none")]
        x5t: Option<String>,
        #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
        x5t_s256: Option<String>,
    },
    #[serde(rename = "EC")]
    Ec {
        #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
        key_use: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alg: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
        crv: String,
        x: String,
        y: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        x5c: Option<Vec<String>>,
        #[serde(rename = "x5t", skip_serializing_if = "Option::is_none")]
        x5t: Option<String>,
        #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
        x5t_s256: Option<String>,
    },
    #[serde(rename = "OKP")]
    Okp {
        #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
        key_use: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alg: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        kid: Option<String>,
        crv: String,
        x: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        x5c: Option<Vec<String>>,
        #[serde(rename = "x5t", skip_serializing_if = "Option::is_none")]
        x5t: Option<String>,
        #[serde(rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
        x5t_s256: Option<String>,
    },
}

impl PublicJwkWire {
    #[must_use]
    pub fn algorithm(&self) -> Option<&str> {
        match self {
            Self::Rsa { alg, .. } | Self::Ec { alg, .. } | Self::Okp { alg, .. } => alg.as_deref(),
        }
    }
}

impl From<PublicJwk> for PublicJwkWire {
    fn from(value: PublicJwk) -> Self {
        match value {
            PublicJwk::Rsa {
                key_use,
                alg,
                kid,
                n,
                e,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Rsa {
                key_use,
                alg,
                kid,
                n,
                e,
                x5c,
                x5t,
                x5t_s256,
            },
            PublicJwk::Ec {
                key_use,
                alg,
                kid,
                crv,
                x,
                y,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Ec {
                key_use,
                alg,
                kid,
                crv,
                x,
                y,
                x5c,
                x5t,
                x5t_s256,
            },
            PublicJwk::Okp {
                key_use,
                alg,
                kid,
                crv,
                x,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Okp {
                key_use,
                alg,
                kid,
                crv,
                x,
                x5c,
                x5t,
                x5t_s256,
            },
        }
    }
}

impl From<&PublicJwk> for PublicJwkWire {
    fn from(value: &PublicJwk) -> Self {
        Self::from(value.clone())
    }
}

impl From<PublicJwkWire> for PublicJwk {
    fn from(value: PublicJwkWire) -> Self {
        match value {
            PublicJwkWire::Rsa {
                key_use,
                alg,
                kid,
                n,
                e,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Rsa {
                key_use,
                alg,
                kid,
                n,
                e,
                x5c,
                x5t,
                x5t_s256,
            },
            PublicJwkWire::Ec {
                key_use,
                alg,
                kid,
                crv,
                x,
                y,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Ec {
                key_use,
                alg,
                kid,
                crv,
                x,
                y,
                x5c,
                x5t,
                x5t_s256,
            },
            PublicJwkWire::Okp {
                key_use,
                alg,
                kid,
                crv,
                x,
                x5c,
                x5t,
                x5t_s256,
            } => Self::Okp {
                key_use,
                alg,
                kid,
                crv,
                x,
                x5c,
                x5t,
                x5t_s256,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{from_value, json, to_value};

    use super::PublicJwkWire;

    #[test]
    fn okp_public_jwk_preserves_certificate_parameters() {
        let value = json!({
            "kty": "OKP",
            "use": "sig",
            "alg": "EdDSA",
            "kid": "kid-ed",
            "crv": "Ed25519",
            "x": "public-key",
            "x5c": ["certificate"],
            "x5t": "sha1-thumbprint",
            "x5t#S256": "sha256-thumbprint"
        });

        let jwk: PublicJwkWire = from_value(value).unwrap();
        let serialized = to_value(jwk).unwrap();

        assert_eq!(serialized["x5c"], json!(["certificate"]));
        assert_eq!(serialized["x5t"], json!("sha1-thumbprint"));
        assert_eq!(serialized["x5t#S256"], json!("sha256-thumbprint"));
    }
}
