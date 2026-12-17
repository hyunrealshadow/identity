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
    domain::key::{JwaSigningAlgorithm, JwkAlgorithm, generator::KeyMaterialError},
    infrastructure::crypto::{
        key::{generate_all_jwks_for_key, generate_encryption_jwks_for_key, generate_jwks_for_key},
        ml_dsa::ml_dsa_public_jwk,
        ml_kem::ml_kem_public_jwks,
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
        key_id: &str,
        certificate_pem: Option<&str>,
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        if let Some((alg, jwk)) = ml_dsa_public_jwk(private_key_pem, key_id, certificate_pem)
            .map_err(key::error::JwkGenerationFailed::map_source())?
        {
            return Ok(vec![GeneratedKeyJwk {
                algorithm: JwkAlgorithm::Signing(alg),
                jwk,
            }]);
        }
        bindings(generate_all_jwks_for_key(
            private_key_pem,
            key_id,
            certificate_pem,
        ))
    }

    fn generate_for(
        &self,
        private_key_pem: &str,
        key_id: &str,
        certificate_pem: Option<&str>,
        signing: &[JwaSigningAlgorithm],
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        if let Some((alg, jwk)) = ml_dsa_public_jwk(private_key_pem, key_id, certificate_pem)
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
        if ml_kem_public_jwks(private_key_pem, key_id)
            .map_err(key::error::JwkGenerationFailed::map_source())?
            .is_some()
        {
            return Err(key::error::JwkGenerationFailed.with_source(
                KeyMaterialError::InvalidInput("KEM keys cannot sign".to_owned()),
            ));
        }
        bindings(generate_jwks_for_key(
            private_key_pem,
            key_id,
            certificate_pem,
            signing,
        ))
    }

    fn generate_for_encryption(
        &self,
        private_key_pem: &str,
        key_id: &str,
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        if let Some(jwks) = ml_kem_public_jwks(private_key_pem, key_id)
            .map_err(key::error::JwkGenerationFailed::map_source())?
        {
            return Ok(jwks);
        }
        let jwks = bindings(generate_encryption_jwks_for_key(private_key_pem, key_id))?;
        if jwks.is_empty() {
            return Err(key::error::JwkGenerationFailed.with_source(
                KeyMaterialError::InvalidInput("the key cannot decrypt".to_owned()),
            ));
        }
        Ok(jwks)
    }
}
