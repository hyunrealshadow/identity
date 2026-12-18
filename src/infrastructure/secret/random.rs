use application::secret::SecretRandom;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use domain::secret::SecretError;

/// The operating system random source.
pub struct SystemSecretRandom(SystemRandom);

impl SystemSecretRandom {
    #[must_use]
    pub fn new() -> Self {
        Self(SystemRandom::new())
    }
}

impl Default for SystemSecretRandom {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretRandom for SystemSecretRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), SecretError> {
        self.0
            .fill(buffer)
            .map_err(|_| SecretError::RandomUnavailable)
    }
}
