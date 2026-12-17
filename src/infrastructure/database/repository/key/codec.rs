use identity_application::key::jwk_wire::PublicJwkWire;
use identity_domain::key::{
    AsymmetricKeyData, JwkAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyJwkOid, KeyOid, KeyType,
    KeyUse, KeyWithMaterial, ParseKeyTypeError, PublicJwk, SymmetricKeyAlgorithm, SymmetricKeyData,
    repository::KeyRepositoryError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_value, to_value};
use uuid::Uuid;

use crate::database::{
    entity::{key, key_jwk},
    repository::shared::decode_nonnullable_expiry,
};

fn default_symmetric_algorithm() -> SymmetricKeyAlgorithmRowDto {
    SymmetricKeyAlgorithmRowDto::XChaCha20Poly1305
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SymmetricKeyAlgorithmRowDto {
    Aes256Gcm,
    XChaCha20Poly1305,
}

impl From<SymmetricKeyAlgorithm> for SymmetricKeyAlgorithmRowDto {
    fn from(value: SymmetricKeyAlgorithm) -> Self {
        match value {
            SymmetricKeyAlgorithm::Aes256Gcm => Self::Aes256Gcm,
            SymmetricKeyAlgorithm::XChaCha20Poly1305 => Self::XChaCha20Poly1305,
        }
    }
}

impl From<SymmetricKeyAlgorithmRowDto> for SymmetricKeyAlgorithm {
    fn from(value: SymmetricKeyAlgorithmRowDto) -> Self {
        match value {
            SymmetricKeyAlgorithmRowDto::Aes256Gcm => Self::Aes256Gcm,
            SymmetricKeyAlgorithmRowDto::XChaCha20Poly1305 => Self::XChaCha20Poly1305,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct SymmetricKeyDataRowDto {
    key: String,
    #[serde(default = "default_symmetric_algorithm")]
    algorithm: SymmetricKeyAlgorithmRowDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
struct AsymmetricKeyDataRowDto {
    public_key: String,
    private_key: String,
    certificate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum KeyDataRowDto {
    Asymmetric(AsymmetricKeyDataRowDto),
    Symmetric(SymmetricKeyDataRowDto),
}

impl From<&KeyData> for KeyDataRowDto {
    fn from(value: &KeyData) -> Self {
        match value {
            KeyData::Asymmetric(data) => Self::Asymmetric(AsymmetricKeyDataRowDto {
                public_key: data.public_key.clone(),
                private_key: data.private_key.clone(),
                certificate: data.certificate.clone(),
            }),
            KeyData::Symmetric(data) => Self::Symmetric(SymmetricKeyDataRowDto {
                key: data.key.clone(),
                algorithm: data.algorithm.into(),
            }),
        }
    }
}

impl From<KeyDataRowDto> for KeyData {
    fn from(value: KeyDataRowDto) -> Self {
        match value {
            KeyDataRowDto::Asymmetric(data) => Self::Asymmetric(AsymmetricKeyData {
                public_key: data.public_key,
                private_key: data.private_key,
                certificate: data.certificate,
            }),
            KeyDataRowDto::Symmetric(data) => Self::Symmetric(SymmetricKeyData {
                key: data.key,
                algorithm: data.algorithm.into(),
            }),
        }
    }
}

pub(crate) fn encode_key_data(data: &KeyData) -> Result<Value, KeyRepositoryError> {
    to_value(KeyDataRowDto::from(data)).map_err(|e| KeyRepositoryError::Storage(Box::new(e)))
}

pub(crate) fn decode_key_data(raw: &Value) -> Result<KeyData, KeyRepositoryError> {
    from_value::<KeyDataRowDto>(raw.clone())
        .map(KeyData::from)
        .map_err(|e| KeyRepositoryError::Storage(Box::new(e)))
}

pub(crate) fn parse_symmetric_algorithm_name(
    raw: &str,
) -> Result<SymmetricKeyAlgorithm, KeyRepositoryError> {
    from_value::<SymmetricKeyAlgorithmRowDto>(Value::String(raw.to_owned()))
        .map(SymmetricKeyAlgorithm::from)
        .map_err(|e| KeyRepositoryError::Storage(Box::new(e)))
}

pub(crate) fn encode_public_jwk(jwk: &PublicJwk) -> Result<Value, KeyRepositoryError> {
    to_value(PublicJwkWire::from(jwk))
        .map_err(|error| KeyRepositoryError::InvalidPublicJwk(error.to_string()))
}

pub(crate) fn decode_public_jwk(raw: Value) -> Result<PublicJwk, KeyRepositoryError> {
    from_value::<PublicJwkWire>(raw)
        .map(PublicJwk::from)
        .map_err(|error| KeyRepositoryError::InvalidPublicJwk(error.to_string()))
}

pub(super) fn normalize_jwk_kid(mut jwk: PublicJwk, oid: Uuid) -> PublicJwk {
    jwk.set_key_id(identity_domain::protocol::identifier::key_id(oid));
    jwk
}

pub(super) fn validate_jwk_algorithm(
    jwk: &PublicJwk,
    algorithm: JwkAlgorithm,
) -> Result<(), KeyRepositoryError> {
    if let Some(jwk_algorithm) = jwk.algorithm()
        && jwk_algorithm != algorithm.as_str()
    {
        return Err(KeyRepositoryError::InvalidPublicJwk(format!(
            "JWK algorithm {jwk_algorithm} does not match binding algorithm {algorithm}"
        )));
    }
    Ok(())
}

pub(super) fn symmetric_algorithm_name(algorithm: SymmetricKeyAlgorithm) -> &'static str {
    match algorithm {
        SymmetricKeyAlgorithm::Aes256Gcm => "AES-256-GCM",
        SymmetricKeyAlgorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
    }
}

pub(super) fn to_key_with_material(
    model: key::Model,
) -> Result<KeyWithMaterial, KeyRepositoryError> {
    let key_type: KeyType = model.r#type.parse().map_err(|error: ParseKeyTypeError| {
        KeyRepositoryError::InvalidKeyType(error.to_string())
    })?;
    let data = decode_key_data(&model.data)?;
    if data.key_type() != key_type {
        return Err(KeyRepositoryError::InvalidKeyType(format!(
            "stored type {key_type} does not match key data"
        )));
    }
    // Bindings are not loaded here: token verification reads keys on every
    // request and never asks for their use.
    let key_use = KeyUse::of(key_type, &[]);
    let (algorithms, has_certificate) = match &data {
        KeyData::Asymmetric(asymmetric) => (Vec::new(), asymmetric.certificate.is_some()),
        KeyData::Symmetric(symmetric) => (
            vec![symmetric_algorithm_name(symmetric.algorithm).to_owned()],
            false,
        ),
    };
    Ok(KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::from_uuid(model.oid),
            key_type,
            key_use,
            algorithms,
            key_ids: Vec::new(),
            has_certificate,
            rotated_from: model.rotated_from_oid.map(KeyOid::from_uuid),
            created_at: model.created_at.instant(),
            expires_at: decode_nonnullable_expiry(model.expires_at),
            rotated_at: model.rotated_at.map(|value| value.instant()),
            revoked_at: model.revoked_at.map(|value| value.instant()),
            updated_at: model.updated_at.map(|value| value.instant()),
        },
        data,
    })
}

pub(super) fn to_key_jwk(model: key_jwk::Model) -> Result<KeyJwk, KeyRepositoryError> {
    let created_at = model.created_at.instant();
    let jwk = decode_public_jwk(model.jwk)?;
    let algorithm = model
        .algorithm
        .parse()
        .map_err(|_| KeyRepositoryError::UnsupportedAlgorithm(model.algorithm.clone()))?;
    validate_jwk_algorithm(&jwk, algorithm)?;
    Ok(KeyJwk {
        oid: KeyJwkOid::from_uuid(model.oid),
        key_oid: KeyOid::from_uuid(model.key_oid),
        algorithm,
        jwk: normalize_jwk_kid(jwk, model.oid),
        created_at,
    })
}

#[cfg(test)]
mod tests {
    use identity_domain::key::{
        AsymmetricKeyData, KeyData, PublicJwk, SymmetricKeyAlgorithm, SymmetricKeyData,
    };
    use serde_json::json;

    use super::{decode_key_data, decode_public_jwk, encode_key_data, encode_public_jwk};

    #[test]
    fn key_data_jsonb_round_trips_exact_wire_format() {
        let asym_no_cert = KeyData::Asymmetric(AsymmetricKeyData {
            public_key: "pub".to_owned(),
            private_key: "priv".to_owned(),
            certificate: None,
        });
        let encoded = encode_key_data(&asym_no_cert).unwrap();
        assert_eq!(
            encoded,
            json!({
                "public_key": "pub",
                "private_key": "priv",
                "certificate": null,
            })
        );
        assert_eq!(decode_key_data(&encoded).unwrap(), asym_no_cert);

        let sym = KeyData::Symmetric(SymmetricKeyData {
            key: "secret".to_owned(),
            algorithm: SymmetricKeyAlgorithm::Aes256Gcm,
        });
        let encoded_sym = encode_key_data(&sym).unwrap();
        assert_eq!(
            encoded_sym,
            json!({
                "key": "secret",
                "algorithm": "aes256_gcm",
            })
        );
        assert_eq!(decode_key_data(&encoded_sym).unwrap(), sym);

        // Legacy rows without an explicit `algorithm` field default to XChaCha20Poly1305.
        let legacy_sym = json!({ "key": "secret" });
        assert_eq!(
            decode_key_data(&legacy_sym).unwrap(),
            KeyData::Symmetric(SymmetricKeyData {
                key: "secret".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            })
        );
    }

    #[test]
    fn public_jwk_jsonb_round_trips_via_wire_dto() {
        let jwk = PublicJwk::Okp {
            key_use: Some("sig".to_owned()),
            alg: Some("EdDSA".to_owned()),
            kid: Some("kid-1".to_owned()),
            crv: "Ed25519".to_owned(),
            x: "abc".to_owned(),
            x5c: None,
            x5t: None,
            x5t_s256: Some("thumb".to_owned()),
        };
        let encoded = encode_public_jwk(&jwk).unwrap();
        assert_eq!(
            encoded,
            json!({
                "kty": "OKP",
                "use": "sig",
                "alg": "EdDSA",
                "kid": "kid-1",
                "crv": "Ed25519",
                "x": "abc",
                "x5t#S256": "thumb",
            })
        );
        assert_eq!(decode_public_jwk(encoded).unwrap(), jwk);
    }
}
