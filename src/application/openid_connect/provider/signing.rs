use super::OpenIdProviderService;
use crate::error::{AppError, codes::provider};
use identity_domain::key::{
    JwaSigningAlgorithm, JwkAlgorithm, JwsAlgorithm, KeyData, KeyWithMaterial,
};

/// Tells the algorithms a key signs with from its public key, so a sealed
/// private key need not be opened.
pub trait SigningAlgorithmDetector: Send + Sync {
    fn detect(&self, public_key_pem: &str) -> Vec<JwaSigningAlgorithm>;
}

/// The algorithms `key` signs with; none for a symmetric key.
pub fn key_signing_algorithms<S>(
    detector: &dyn SigningAlgorithmDetector,
    key: &KeyWithMaterial<S>,
) -> Vec<JwaSigningAlgorithm> {
    match &key.data {
        KeyData::Asymmetric(data) => detector.detect(&data.public_key),
        KeyData::Symmetric(_) => Vec::new(),
    }
}

pub(super) fn detect_id_token_signing_algorithms<S>(
    keys: &[KeyWithMaterial<S>],
    detector: &dyn SigningAlgorithmDetector,
) -> Vec<JwsAlgorithm> {
    let mut algos = Vec::new();
    for key in keys {
        algos.extend(
            key_signing_algorithms(detector, key)
                .into_iter()
                .map(JwsAlgorithm::Asymmetric),
        );
    }
    algos.sort_unstable_by_key(|algorithm| algorithm.as_str());
    algos.dedup();
    algos
}

impl OpenIdProviderService {
    pub(super) async fn compute_id_token_signing_algos(
        &self,
    ) -> Result<Vec<JwsAlgorithm>, AppError> {
        let values = match self.key_repo {
            Some(ref key_repo) => {
                let keys = key_repo
                    .list_active_asymmetric()
                    .await
                    .map_err(provider::error::KeyLookupFailed::map_source())?;
                let bindings = key_repo
                    .list_active_jwks()
                    .await
                    .map_err(provider::error::KeyLookupFailed::map_source())?;
                if !bindings.is_empty() {
                    let mut algorithms = bindings
                        .into_iter()
                        .filter(|binding| {
                            keys.iter().any(|key| key.descriptor.oid == binding.key_oid)
                        })
                        .filter_map(|binding| match binding.algorithm {
                            JwkAlgorithm::Signing(algorithm) => {
                                Some(JwsAlgorithm::Asymmetric(algorithm))
                            }
                            JwkAlgorithm::Encryption(_) => None,
                        })
                        .collect::<Vec<_>>();
                    algorithms.sort_unstable_by_key(|algorithm| algorithm.as_str());
                    algorithms.dedup();
                    return Ok(append_conformance_none_alg(algorithms));
                }
                let detected = self
                    .signing_algorithm_detector
                    .as_ref()
                    .map(|detector| detect_id_token_signing_algorithms(&keys, detector.as_ref()))
                    .unwrap_or_default();
                if detected.is_empty() {
                    self.capabilities
                        .id_token_signing_alg_values_supported
                        .clone()
                } else {
                    detected
                }
            }
            None => self
                .capabilities
                .id_token_signing_alg_values_supported
                .clone(),
        };
        Ok(append_conformance_none_alg(values))
    }
}

#[cfg(feature = "allow-none-alg")]
pub(super) fn append_conformance_none_alg(mut values: Vec<JwsAlgorithm>) -> Vec<JwsAlgorithm> {
    if !values.contains(&JwsAlgorithm::None) {
        values.push(JwsAlgorithm::None);
    }
    values
}

#[cfg(not(feature = "allow-none-alg"))]
pub(super) fn append_conformance_none_alg(values: Vec<JwsAlgorithm>) -> Vec<JwsAlgorithm> {
    values
}
