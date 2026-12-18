pub(crate) mod key_tests;

use identity_domain::{
    key::{KeyWithMaterial, StoredKey},
    secret::{HeldSecret, SecretRef},
};

/// `key` as the store holds it, for code that reads only its public parts.
pub(crate) fn stored(key: &KeyWithMaterial) -> StoredKey {
    key.clone()
        .try_map_secret(|_| {
            Ok::<_, std::convert::Infallible>(HeldSecret::new(SecretRef::generate(), None))
        })
        .unwrap_or_else(|never| match never {})
}
