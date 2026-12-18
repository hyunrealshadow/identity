use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::{
    key::{DataProtectionKeyRing, JwkAlgorithm, KeyData, KeyJwk, KeyWithMaterial},
    protocol::identifier::key_id,
};

use crate::{
    error::AppError,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider, RuntimeSigningKey},
};

/// A runtime key ring that never refreshes.
pub(crate) struct StaticKeyRing(pub Arc<RuntimeKeyRing>);

#[async_trait]
impl RuntimeKeyRingProvider for StaticKeyRing {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        Arc::clone(&self.0)
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        Ok(())
    }
}

/// The ring an instance storing `keys` and publishing `bindings` would
/// open: the keys themselves, and the first signing binding as the default.
pub(crate) fn opened_key_ring(
    keys: &[KeyWithMaterial],
    bindings: &[KeyJwk],
) -> Arc<dyn RuntimeKeyRingProvider> {
    let signing_key = bindings.iter().find_map(|binding| {
        let JwkAlgorithm::Signing(algorithm) = binding.algorithm else {
            return None;
        };
        keys.iter()
            .find(|key| key.descriptor.oid == binding.key_oid)
            .and_then(|key| match &key.data {
                KeyData::Asymmetric(data) => Some(RuntimeSigningKey {
                    key_id: key_id(binding.oid),
                    private_key_pem: data.private_key.clone(),
                    algorithm,
                }),
                KeyData::Symmetric(_) => None,
            })
    });
    let asymmetric_keys = keys
        .iter()
        .filter(|key| matches!(key.data, KeyData::Asymmetric(_)))
        .cloned()
        .collect();
    Arc::new(StaticKeyRing(Arc::new(
        RuntimeKeyRing::new(DataProtectionKeyRing::new(vec![]), signing_key)
            .with_asymmetric_keys(asymmetric_keys),
    )))
}
