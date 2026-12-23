use std::fmt;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use identity_domain::{
    key::{KeyData, KeyOid, KeyWithMaterial, SymmetricKeyAlgorithm},
    pseudonym::{PSEUDONYM_DIGEST_SIZE, Pseudonym},
};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Computes HMAC-SHA256 pseudonyms with one pseudonymization key.
#[derive(Clone)]
pub struct Pseudonymizer {
    key_oid: KeyOid,
    mac: Hmac<Sha256>,
}

impl fmt::Debug for Pseudonymizer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pseudonymizer")
            .field("key_oid", &self.key_oid)
            .finish_non_exhaustive()
    }
}

impl Pseudonymizer {
    /// `None` when `key` is not a readable pseudonymization key.
    #[must_use]
    pub fn from_key(key: &KeyWithMaterial) -> Option<Self> {
        let KeyData::Symmetric(data) = &key.data else {
            return None;
        };
        if data.algorithm != SymmetricKeyAlgorithm::HmacSha256 {
            return None;
        }
        let bytes = Zeroizing::new(STANDARD.decode(&data.key).ok()?);
        if bytes.is_empty() {
            return None;
        }
        Some(Self {
            key_oid: key.descriptor.oid,
            mac: Hmac::new_from_slice(&bytes).ok()?,
        })
    }

    /// Stable MAC of `value` for one purpose. The purpose is part of the
    /// input, so equal values of different fields cannot be conflated.
    #[must_use]
    pub fn digest(&self, purpose: &str, value: &str) -> [u8; PSEUDONYM_DIGEST_SIZE] {
        let mut mac = self.mac.clone();
        mac.update(purpose.as_bytes());
        mac.update(b"\0");
        mac.update(value.as_bytes());
        mac.finalize().into_bytes().into()
    }

    #[must_use]
    pub fn pseudonymize<P: AsRef<str>>(&self, purpose: P, value: &str) -> Pseudonym<P> {
        Pseudonym {
            key_oid: self.key_oid,
            digest: self.digest(purpose.as_ref(), value),
            purpose,
        }
    }
}
