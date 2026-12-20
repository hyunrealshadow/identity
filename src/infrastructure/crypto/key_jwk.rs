use josekit::jwk::Jwk;
use serde_json::{from_value, to_value};

use crate::{
    application::{
        error::{AppError, codes::key},
        key::{
            asymmetric::{GeneratedKeyJwk, KeyJwkGenerator},
            jwk_wire::PublicJwkWire,
        },
    },
    domain::key::{
        JwaEncryptionAlgorithm, JwaSigningAlgorithm, JwkAlgorithm, generator::KeyMaterialError,
    },
    infrastructure::crypto::{
        key::{generate_all_jwks_for_key, generate_encryption_jwk_for_key, generate_jwks_for_key},
        ml_dsa::ml_dsa_public_jwk,
        ml_kem::{infer_ml_kem_algorithm_from_private_key_pem, ml_kem_public_jwk},
    },
};

pub struct KeyJwkGeneratorImpl;

fn bindings(
    generated: Result<Vec<(String, Jwk)>, KeyMaterialError>,
) -> Result<Vec<GeneratedKeyJwk>, AppError> {
    generated
        .map_err(key::error::JwkGenerationFailed::map_source())?
        .into_iter()
        .map(|(algorithm, jwk)| {
            let jwk_value =
                to_value(jwk).map_err(key::error::JwkSerializationFailed::map_source())?;
            let jwk = from_value::<PublicJwkWire>(jwk_value)
                .map_err(key::error::JwkSerializationFailed::map_source())?
                .into();
            let algorithm = algorithm
                .parse()
                .map_err(|_| key::error::UnsupportedAlgorithm::new(&algorithm).into_error())?;
            Ok(GeneratedKeyJwk { algorithm, jwk })
        })
        .collect()
}

impl KeyJwkGenerator for KeyJwkGeneratorImpl {
    fn generate(
        &self,
        private_key_pem: &str,
        certificate_pem: Option<&str>,
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        if let Some((alg, jwk)) = ml_dsa_public_jwk(private_key_pem, certificate_pem)
            .map_err(key::error::JwkGenerationFailed::map_source())?
        {
            return Ok(vec![GeneratedKeyJwk {
                algorithm: JwkAlgorithm::Signing(alg),
                jwk,
            }]);
        }
        bindings(generate_all_jwks_for_key(private_key_pem, certificate_pem))
    }

    fn generate_for(
        &self,
        private_key_pem: &str,
        certificate_pem: Option<&str>,
        signing: &[JwaSigningAlgorithm],
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        if let Some((alg, jwk)) = ml_dsa_public_jwk(private_key_pem, certificate_pem)
            .map_err(key::error::JwkGenerationFailed::map_source())?
        {
            if !signing.contains(&alg) {
                return Err(key::error::JwkGenerationFailed.with_source(
                    KeyMaterialError::InvalidInput(format!(
                        "the key cannot sign with {}",
                        signing.first().map_or("none", |item| item.as_str())
                    )),
                ));
            }
            return Ok(vec![GeneratedKeyJwk {
                algorithm: JwkAlgorithm::Signing(alg),
                jwk,
            }]);
        }
        if infer_ml_kem_algorithm_from_private_key_pem(private_key_pem).is_some() {
            return Err(key::error::JwkGenerationFailed.with_source(
                KeyMaterialError::InvalidInput("KEM keys cannot sign".to_owned()),
            ));
        }
        bindings(generate_jwks_for_key(
            private_key_pem,
            certificate_pem,
            signing,
        ))
    }

    fn generate_for_encryption(
        &self,
        private_key_pem: &str,
        encryption: JwaEncryptionAlgorithm,
    ) -> Result<GeneratedKeyJwk, AppError> {
        if let Some(jwk) = ml_kem_public_jwk(private_key_pem, encryption)
            .map_err(key::error::JwkGenerationFailed::map_source())?
        {
            return Ok(jwk);
        }
        bindings(generate_encryption_jwk_for_key(private_key_pem, encryption).map(|jwk| vec![jwk]))?
            .pop()
            .ok_or_else(|| {
                key::error::JwkGenerationFailed.with_source(KeyMaterialError::InvalidInput(
                    "the key cannot decrypt".to_owned(),
                ))
            })
    }
}
