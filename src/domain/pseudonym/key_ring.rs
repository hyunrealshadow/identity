use std::cmp::Reverse;

use crate::key::{KeyOid, KeyWithMaterial};

/// The pseudonymization keys that are not revoked, newest first.
///
/// Expiry does not matter here: telemetry outlives the keys it was written
/// with, so a replaced key stays convertible until it is revoked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PseudonymKeyRing {
    keys: Vec<KeyWithMaterial>,
}

impl PseudonymKeyRing {
    #[must_use]
    pub fn new(mut keys: Vec<KeyWithMaterial>) -> Self {
        keys.retain(|key| key.descriptor.revoked_at.is_none());
        keys.sort_by_key(|key| Reverse(key.descriptor.created_at));
        Self { keys }
    }

    /// The key new pseudonyms are made with.
    #[must_use]
    pub fn current(&self) -> Option<&KeyWithMaterial> {
        self.keys.first()
    }

    #[must_use]
    pub fn key(&self, oid: KeyOid) -> Option<&KeyWithMaterial> {
        self.keys.iter().find(|key| key.descriptor.oid == oid)
    }

    #[must_use]
    pub fn keys(&self) -> &[KeyWithMaterial] {
        &self.keys
    }
}
