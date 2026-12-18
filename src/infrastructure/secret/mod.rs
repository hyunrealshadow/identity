//! Sealing secrets at rest: XChaCha20-Poly1305, the system random source and
//! the operator-supplied key encryption keys.

mod cipher;
mod kek;
mod random;

pub use cipher::XChaCha20SecretCipher;
pub use kek::{KekRingError, StaticKeyEncryptionKeyRing};
pub use random::SystemSecretRandom;

#[cfg(test)]
mod tests;
