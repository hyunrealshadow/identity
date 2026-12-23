use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use identity_domain::{
    key::{DataProtectionKeyRing, JwaSigningAlgorithm, KeyOid, KeyWithMaterial},
    pseudonym::PseudonymKeyRing,
    secret::SecretRef,
};

use crate::application::error::AppError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSigningKey {
    pub key_id: String,
    pub private_key_pem: String,
    pub algorithm: JwaSigningAlgorithm,
}

/// The keys this instance signs, decrypts, protects data and computes
/// pseudonyms with, opened once when the ring is loaded. Requests take keys from here and never
/// open a stored key themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeKeyRing {
    data_protection: DataProtectionKeyRing,
    pseudonymization: PseudonymKeyRing,
    signing_key: Option<RuntimeSigningKey>,
    asymmetric_keys: Vec<KeyWithMaterial>,
    /// The stored secret each opened key came from, so a reload opens only
    /// keys that are new or whose secret changed.
    opened_from: HashMap<KeyOid, SecretRef>,
}

impl RuntimeKeyRing {
    #[must_use]
    pub fn new(
        data_protection: DataProtectionKeyRing,
        signing_key: Option<RuntimeSigningKey>,
    ) -> Self {
        Self {
            data_protection,
            pseudonymization: PseudonymKeyRing::default(),
            signing_key,
            asymmetric_keys: Vec::new(),
            opened_from: HashMap::new(),
        }
    }

    /// Every usable asymmetric key, newest first.
    #[must_use]
    pub fn with_asymmetric_keys(mut self, keys: Vec<KeyWithMaterial>) -> Self {
        self.asymmetric_keys = keys;
        self
    }

    #[must_use]
    pub fn with_pseudonymization(mut self, keys: PseudonymKeyRing) -> Self {
        self.pseudonymization = keys;
        self
    }

    /// The stored secret each opened key came from.
    #[must_use]
    pub fn with_opened_from(mut self, opened_from: HashMap<KeyOid, SecretRef>) -> Self {
        self.opened_from = opened_from;
        self
    }

    #[must_use]
    pub fn data_protection(&self) -> &DataProtectionKeyRing {
        &self.data_protection
    }

    #[must_use]
    pub fn pseudonymization(&self) -> &PseudonymKeyRing {
        &self.pseudonymization
    }

    #[must_use]
    pub fn signing_key(&self) -> Option<&RuntimeSigningKey> {
        self.signing_key.as_ref()
    }

    /// Every usable asymmetric key, newest first.
    #[must_use]
    pub fn asymmetric_keys(&self) -> &[KeyWithMaterial] {
        &self.asymmetric_keys
    }

    #[must_use]
    pub fn asymmetric_key(&self, oid: KeyOid) -> Option<&KeyWithMaterial> {
        self.asymmetric_keys
            .iter()
            .find(|key| key.descriptor.oid == oid)
    }

    /// The opened key for `oid` if it was opened from `reference`.
    #[must_use]
    pub fn opened(&self, oid: KeyOid, reference: SecretRef) -> Option<&KeyWithMaterial> {
        if self.opened_from.get(&oid) != Some(&reference) {
            return None;
        }
        self.asymmetric_key(oid)
            .or_else(|| self.data_protection.decrypting_key(&oid))
            .or_else(|| self.pseudonymization.key(oid))
    }
}

#[async_trait]
pub trait RuntimeKeyRingProvider: Send + Sync {
    fn current_value(&self) -> Arc<RuntimeKeyRing>;

    async fn refresh_value(&self) -> Result<(), AppError>;
}
