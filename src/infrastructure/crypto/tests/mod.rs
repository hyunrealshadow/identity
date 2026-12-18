pub(crate) mod key_tests;

use identity_domain::{
    key::KeyWithMaterial,
    secret::{HeldSecret, HoldsSecret, SecretRef, Stored},
};

/// `key` as the store holds it, for code that reads only its public parts.
pub(crate) fn stored(key: &KeyWithMaterial) -> Stored<KeyWithMaterial> {
    key.clone()
        .try_map_secrets(|_, _| {
            Ok::<_, std::convert::Infallible>(HeldSecret::new(SecretRef::generate(), None))
        })
        .unwrap_or_else(|never| match never {})
}
