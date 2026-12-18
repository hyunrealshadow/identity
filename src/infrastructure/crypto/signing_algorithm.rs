use super::key::signing_algorithms_for_public_key_pem;
#[cfg(test)]
use super::key::{infer_algorithm_from_private_key_pem, jwa_algorithm_can_sign};
use crate::{
    application::openid_connect::provider::SigningAlgorithmDetector,
    domain::key::{JwaSigningAlgorithm, KeyData, KeyWithMaterial},
};

pub struct SigningAlgorithmDetectorImpl;

impl SigningAlgorithmDetector for SigningAlgorithmDetectorImpl {
    fn detect(&self, key: &KeyWithMaterial) -> Vec<JwaSigningAlgorithm> {
        let KeyData::Asymmetric(data) = &key.data else {
            return vec![];
        };
        signing_algorithms_for_public_key_pem(&data.public_key)
    }
}

/// The algorithms a private key can sign with, to check the public key
/// reading against.
#[cfg(test)]
pub(crate) fn private_key_signing_algorithms(private_key_pem: &str) -> Vec<JwaSigningAlgorithm> {
    let Ok(algorithm) = infer_algorithm_from_private_key_pem(private_key_pem) else {
        return vec![];
    };
    let pem = private_key_pem.as_bytes();
    JwaSigningAlgorithm::trials_for_key_type(&algorithm)
        .iter()
        .copied()
        .filter(|jwa| jwa_algorithm_can_sign(*jwa, pem))
        .collect()
}
