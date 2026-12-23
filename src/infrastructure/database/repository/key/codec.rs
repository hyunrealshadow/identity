use identity_application::key::jwk_wire::PublicJwkWire;
use std::collections::HashMap;

use identity_domain::{
    key::{
        AsymmetricKeyData, JwkAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyJwkOid, KeyOid,
        KeyType, KeyUse, KeyWithMaterial, ParseKeyTypeError, PublicJwk, SymmetricKeyAlgorithm,
        SymmetricKeyData, repository::KeyRepositoryError,
    },
    secret::{HeldSecret, SealedSecret, SecretRef, Stored},
};
use sea_orm::{ColumnTrait, Condition, sea_query::ExprTrait};
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_value, to_value};
use uuid::Uuid;

use crate::database::{
    entity::{key, key_jwk},
    query::json_text,
    repository::{secret::reference::SecretRefJson, shared::decode_nonnullable_expiry},
};

fn default_symmetric_algorithm() -> SymmetricKeyAlgorithmRowDto {
    SymmetricKeyAlgorithmRowDto::XChaCha20Poly1305
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum SymmetricKeyAlgorithmRowDto {
    Aes256Gcm,
    XChaCha20Poly1305,
    HmacSha256,
}

impl From<SymmetricKeyAlgorithm> for SymmetricKeyAlgorithmRowDto {
    fn from(value: SymmetricKeyAlgorithm) -> Self {
        match value {
            SymmetricKeyAlgorithm::Aes256Gcm => Self::Aes256Gcm,
            SymmetricKeyAlgorithm::XChaCha20Poly1305 => Self::XChaCha20Poly1305,
            SymmetricKeyAlgorithm::HmacSha256 => Self::HmacSha256,
        }
    }
}

impl From<SymmetricKeyAlgorithmRowDto> for SymmetricKeyAlgorithm {
    fn from(value: SymmetricKeyAlgorithmRowDto) -> Self {
        match value {
            SymmetricKeyAlgorithmRowDto::Aes256Gcm => Self::Aes256Gcm,
            SymmetricKeyAlgorithmRowDto::XChaCha20Poly1305 => Self::XChaCha20Poly1305,
            SymmetricKeyAlgorithmRowDto::HmacSha256 => Self::HmacSha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct SymmetricKeyDataRowDto {
    key: SecretRefJson,
    #[serde(default = "default_symmetric_algorithm")]
    algorithm: SymmetricKeyAlgorithmRowDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct AsymmetricKeyDataRowDto {
    public_key: String,
    private_key: SecretRefJson,
    certificate: Option<String>,
}

/// `key.data`: the public parts of a key and a reference to its sealed
/// secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum KeyDataRowDto {
    Asymmetric(AsymmetricKeyDataRowDto),
    Symmetric(SymmetricKeyDataRowDto),
}

impl From<&KeyData<SecretRef>> for KeyDataRowDto {
    fn from(value: &KeyData<SecretRef>) -> Self {
        match value {
            KeyData::Asymmetric(data) => Self::Asymmetric(AsymmetricKeyDataRowDto {
                public_key: data.public_key.clone(),
                private_key: data.private_key.into(),
                certificate: data.certificate.clone(),
            }),
            KeyData::Symmetric(data) => Self::Symmetric(SymmetricKeyDataRowDto {
                key: data.key.into(),
                algorithm: data.algorithm.into(),
            }),
        }
    }
}

impl From<KeyDataRowDto> for KeyData<SecretRef> {
    fn from(value: KeyDataRowDto) -> Self {
        match value {
            KeyDataRowDto::Asymmetric(data) => Self::Asymmetric(AsymmetricKeyData {
                public_key: data.public_key,
                private_key: data.private_key.into(),
                certificate: data.certificate,
            }),
            KeyDataRowDto::Symmetric(data) => Self::Symmetric(SymmetricKeyData {
                key: data.key.into(),
                algorithm: data.algorithm.into(),
            }),
        }
    }
}

pub(crate) fn encode_key_data(data: &KeyData<SecretRef>) -> Result<Value, KeyRepositoryError> {
    to_value(KeyDataRowDto::from(data)).map_err(|e| KeyRepositoryError::Storage(Box::new(e)))
}

pub(crate) fn decode_key_data(raw: &Value) -> Result<KeyData<SecretRef>, KeyRepositoryError> {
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

/// Selects the symmetric key rows of `key_use`, which only their algorithm
/// tells.
pub(super) fn symmetric_use_condition(key_use: KeyUse) -> Condition {
    let algorithm = || json_text((key::Entity, key::Column::Data), "algorithm");
    let hmac = "hmac_sha256";
    let of_use = if key_use == KeyUse::Pseudonymization {
        Condition::all().add(algorithm().eq(hmac))
    } else {
        Condition::any()
            .add(algorithm().is_null())
            .add(algorithm().ne(hmac))
    };
    Condition::all()
        .add(key::Column::Type.eq(KeyType::Symmetric.to_string()))
        .add(of_use)
}

pub(super) fn symmetric_algorithm_name(algorithm: SymmetricKeyAlgorithm) -> &'static str {
    match algorithm {
        SymmetricKeyAlgorithm::Aes256Gcm => "AES-256-GCM",
        SymmetricKeyAlgorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
        SymmetricKeyAlgorithm::HmacSha256 => "HMAC-SHA256",
    }
}

/// The key a row stores, its secret attached from `secrets` when found.
pub(super) fn to_stored_key(
    model: key::Model,
    secrets: &HashMap<SecretRef, SealedSecret>,
) -> Result<Stored<KeyWithMaterial>, KeyRepositoryError> {
    let key_type: KeyType = model.r#type.parse().map_err(|error: ParseKeyTypeError| {
        KeyRepositoryError::InvalidKeyType(error.to_string())
    })?;
    let data = decode_key_data(&model.data)?
        .map_secret_ref(|reference| HeldSecret::new(*reference, secrets.get(reference).cloned()));
    if data.key_type() != key_type {
        return Err(KeyRepositoryError::InvalidKeyType(format!(
            "stored type {key_type} does not match key data"
        )));
    }
    // Bindings are not loaded here: token verification reads keys on every
    // request and never asks for the use of an asymmetric key.
    let key_use = match &data {
        KeyData::Asymmetric(_) => KeyUse::of_published(&[]),
        KeyData::Symmetric(symmetric) => symmetric.algorithm.key_use(),
    };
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

/// A binding read together with the key it belongs to, as
/// `find_also_related(key::Entity)` returns it.
pub(super) fn to_key_jwk_of(
    (model, key): (key_jwk::Model, Option<key::Model>),
) -> Result<KeyJwk, KeyRepositoryError> {
    let key = key.ok_or_else(|| {
        KeyRepositoryError::Storage(Box::new(sea_orm::DbErr::RecordNotFound(
            "the key of a published JWK".to_owned(),
        )))
    })?;
    to_key_jwk(model, key.oid)
}

/// A binding of the key `key_oid`.
pub(super) fn to_key_jwk(
    model: key_jwk::Model,
    key_oid: Uuid,
) -> Result<KeyJwk, KeyRepositoryError> {
    let created_at = model.created_at.instant();
    let jwk = decode_public_jwk(model.jwk)?;
    let algorithm = model
        .algorithm
        .parse()
        .map_err(|_| KeyRepositoryError::UnsupportedAlgorithm(model.algorithm.clone()))?;
    validate_jwk_algorithm(&jwk, algorithm)?;
    Ok(KeyJwk {
        oid: KeyJwkOid::from_uuid(model.oid),
        key_oid: KeyOid::from_uuid(key_oid),
        algorithm,
        jwk: normalize_jwk_kid(jwk, model.oid),
        created_at,
    })
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        key::{AsymmetricKeyData, KeyData, PublicJwk, SymmetricKeyAlgorithm, SymmetricKeyData},
        secret::SecretRef,
    };
    use serde_json::json;

    use super::{decode_key_data, decode_public_jwk, encode_key_data, encode_public_jwk};

    #[test]
    fn key_data_keeps_only_a_reference_to_the_secret() {
        let private = SecretRef::generate();
        let asym_no_cert = KeyData::Asymmetric(AsymmetricKeyData {
            public_key: "pub".to_owned(),
            private_key: private,
            certificate: None,
        });
        let encoded = encode_key_data(&asym_no_cert).unwrap();
        assert_eq!(
            encoded,
            json!({
                "public_key": "pub",
                "private_key": { "secret_ref": private.as_uuid() },
                "certificate": null,
            })
        );
        assert_eq!(decode_key_data(&encoded).unwrap(), asym_no_cert);

        let symmetric = SecretRef::generate();
        let sym = KeyData::Symmetric(SymmetricKeyData {
            key: symmetric,
            algorithm: SymmetricKeyAlgorithm::Aes256Gcm,
        });
        let encoded_sym = encode_key_data(&sym).unwrap();
        assert_eq!(
            encoded_sym,
            json!({
                "key": { "secret_ref": symmetric.as_uuid() },
                "algorithm": "aes256_gcm",
            })
        );
        assert_eq!(decode_key_data(&encoded_sym).unwrap(), sym);
    }

    #[test]
    fn plaintext_key_data_is_not_read() {
        for plaintext in [
            json!({ "public_key": "pub", "private_key": "priv", "certificate": null }),
            json!({ "key": "secret", "algorithm": "aes256_gcm" }),
            json!({ "key": { "secret_ref": SecretRef::generate().as_uuid(), "value": "secret" } }),
        ] {
            assert!(decode_key_data(&plaintext).is_err(), "{plaintext}");
        }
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
