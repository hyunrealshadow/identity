use std::{collections::HashMap, fmt};

use application::secret::KeyEncryptionKeyRing;
use base64::{Engine, engine::general_purpose::STANDARD};
use domain::secret::{
    KekId, SecretError,
    format::{KEY_SIZE, NONCE_SIZE},
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::xchacha20;

/// Why the configured key encryption keys cannot be used. Never carries key
/// material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KekRingError {
    #[error("no key encryption key is configured")]
    Empty,
    #[error("key encryption key {0} is configured more than once")]
    Duplicate(KekId),
    #[error("key encryption key {0} must be standard base64 of exactly {KEY_SIZE} bytes")]
    InvalidMaterial(KekId),
    #[error("the active key encryption key {0} is not configured")]
    ActiveMissing(KekId),
    #[error("retired key encryption key {0} is not configured")]
    RetiredMissing(KekId),
    #[error("the active key encryption key {0} cannot be retired")]
    ActiveRetired(KekId),
}

/// Key encryption keys supplied by the operator outside the database.
pub struct StaticKeyEncryptionKeyRing {
    active: KekId,
    retired: Vec<KekId>,
    keys: HashMap<KekId, Zeroizing<[u8; KEY_SIZE]>>,
}

impl StaticKeyEncryptionKeyRing {
    /// Builds the ring from each key's encoded material: standard base64 of
    /// 32 bytes, surrounding whitespace ignored.
    pub fn new(
        active: KekId,
        encoded: Vec<(KekId, Zeroizing<Vec<u8>>)>,
    ) -> Result<Self, KekRingError> {
        if encoded.is_empty() {
            return Err(KekRingError::Empty);
        }
        let mut keys = HashMap::with_capacity(encoded.len());
        for (kid, material) in encoded {
            let key =
                decode_key(&material).ok_or_else(|| KekRingError::InvalidMaterial(kid.clone()))?;
            if keys.contains_key(&kid) {
                return Err(KekRingError::Duplicate(kid));
            }
            keys.insert(kid, key);
        }
        if !keys.contains_key(&active) {
            return Err(KekRingError::ActiveMissing(active));
        }
        Ok(Self {
            active,
            retired: Vec::new(),
            keys,
        })
    }

    /// Marks `retired` as keys whose secrets are to be rewrapped with the
    /// active key. Each must be configured, and none may be the active key.
    pub fn with_retired(mut self, retired: Vec<KekId>) -> Result<Self, KekRingError> {
        for kid in &retired {
            if kid == &self.active {
                return Err(KekRingError::ActiveRetired(kid.clone()));
            }
            if !self.keys.contains_key(kid) {
                return Err(KekRingError::RetiredMissing(kid.clone()));
            }
        }
        self.retired = retired;
        self.retired.sort();
        self.retired.dedup();
        Ok(self)
    }

    fn key(&self, kid: &KekId) -> Result<&[u8; KEY_SIZE], SecretError> {
        self.keys
            .get(kid)
            .map(|key| &**key)
            .ok_or(SecretError::KeyUnavailable)
    }
}

fn decode_key(material: &[u8]) -> Option<Zeroizing<[u8; KEY_SIZE]>> {
    let text = material.trim_ascii();
    let decoded = Zeroizing::new(STANDARD.decode(text).ok()?);
    let mut key = Zeroizing::new([0_u8; KEY_SIZE]);
    if decoded.len() != KEY_SIZE {
        return None;
    }
    key.copy_from_slice(&decoded);
    Some(key)
}

impl fmt::Debug for StaticKeyEncryptionKeyRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut kids = self.keys.keys().collect::<Vec<_>>();
        kids.sort();
        formatter
            .debug_struct("StaticKeyEncryptionKeyRing")
            .field("active", &self.active)
            .field("retired", &self.retired)
            .field("kids", &kids)
            .finish()
    }
}

impl KeyEncryptionKeyRing for StaticKeyEncryptionKeyRing {
    fn active(&self) -> &KekId {
        &self.active
    }

    fn retired(&self) -> &[KekId] {
        &self.retired
    }

    fn holds(&self, kid: &KekId) -> bool {
        self.keys.contains_key(kid)
    }

    fn wrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        dek: &[u8; KEY_SIZE],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        xchacha20::encrypt_with_nonce(self.key(kid)?, nonce, dek, aad)
            .map_err(|_| SecretError::EncryptionFailed)
    }

    fn unwrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_SIZE]>, SecretError> {
        let plain = Zeroizing::new(
            xchacha20::decrypt(self.key(kid)?, nonce, wrapped, aad)
                .map_err(|_| SecretError::Corrupt)?,
        );
        let mut dek = Zeroizing::new([0_u8; KEY_SIZE]);
        if plain.len() != KEY_SIZE {
            return Err(SecretError::Corrupt);
        }
        dek.copy_from_slice(&plain);
        Ok(dek)
    }
}
