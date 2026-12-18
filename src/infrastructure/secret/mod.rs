//! Sealing secrets at rest: XChaCha20-Poly1305, the system random source and
//! the operator-supplied key encryption keys.

mod cipher;
mod kek;
mod random;

pub use cipher::XChaCha20SecretCipher;
pub use kek::{KekRingError, StaticKeyEncryptionKeyRing};
pub use random::SystemSecretRandom;

use std::sync::Arc;

use application::secret::{SecretRandom, SecretSealer};
use base64::{Engine, engine::general_purpose::STANDARD};
use domain::secret::{KekId, format::KEY_SIZE};
use zeroize::Zeroizing;

/// The sealer for the configured key encryption keys.
#[must_use]
pub fn secret_sealer(ring: StaticKeyEncryptionKeyRing) -> Arc<SecretSealer> {
    Arc::new(SecretSealer::new(
        Arc::new(ring),
        Arc::new(XChaCha20SecretCipher),
        Arc::new(SystemSecretRandom::new()),
    ))
}

/// A sealer under a random key that lives only in this process, for tests and
/// tools whose secrets never outlive them.
pub fn ephemeral_secret_sealer() -> Result<Arc<SecretSealer>, domain::secret::SecretError> {
    let random = SystemSecretRandom::new();
    let mut key = Zeroizing::new([0_u8; KEY_SIZE]);
    random.fill(key.as_mut())?;
    let kid = KekId::new("ephemeral").expect("valid key id");
    let encoded = Zeroizing::new(STANDARD.encode(key.as_ref()).into_bytes());
    let ring = StaticKeyEncryptionKeyRing::new(kid.clone(), vec![(kid, encoded)])
        .expect("a freshly generated key is valid");
    Ok(secret_sealer(ring))
}

#[cfg(test)]
mod tests;
