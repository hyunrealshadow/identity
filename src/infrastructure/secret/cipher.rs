use application::secret::SecretCipher;
use domain::secret::{
    SecretError,
    format::{KEY_SIZE, NONCE_SIZE},
};
use zeroize::Zeroizing;

use crate::crypto::xchacha20;

/// XChaCha20-Poly1305 with the tag appended to the ciphertext.
pub struct XChaCha20SecretCipher;

impl SecretCipher for XChaCha20SecretCipher {
    fn encrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        xchacha20::encrypt_with_nonce(key, nonce, plaintext, aad)
            .map_err(|_| SecretError::EncryptionFailed)
    }

    fn decrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        xchacha20::decrypt(key, nonce, ciphertext, aad)
            .map(Zeroizing::new)
            .map_err(|_| SecretError::Corrupt)
    }
}
