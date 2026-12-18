//! A key's secret between memory and storage. Keys are sealed for the OID
//! they are stored under and opened only by the runtime key ring.

use identity_domain::{
    key::{KeyData, KeyOid, KeyWithMaterial, SealedKeyData, StoredKey, key_secret_owner},
    secret::{SecretError, SecretValue},
};

use crate::secret::SecretSealer;

/// Seals the secret of `data` for the key stored as `oid`.
pub fn seal_key_data(
    sealer: &SecretSealer,
    oid: KeyOid,
    data: KeyData,
) -> Result<SealedKeyData, SecretError> {
    let owner = key_secret_owner(oid);
    let purpose = data.secret_purpose();
    data.try_map_secret(|secret| sealer.seal(owner, purpose, secret.as_bytes()))
}

/// Opens the secret of a stored key, checking that it is the secret this key
/// holds for its purpose.
pub fn open_key(sealer: &SecretSealer, key: StoredKey) -> Result<KeyWithMaterial, SecretError> {
    let owner = key_secret_owner(key.descriptor.oid);
    let purpose = key.data.secret_purpose();
    key.try_map_secret(|held| {
        let sealed = held.sealed.as_ref().ok_or(SecretError::NotFound)?;
        let value: SecretValue = sealer.open(&held.expectation(owner, purpose), sealed)?;
        Ok(value.expose_str()?.to_owned())
    })
}

/// A stored key whose secret was not found, for tests of code that reads
/// only a key's public parts.
#[cfg(test)]
#[must_use]
pub(crate) fn stored_without_secret(key: KeyWithMaterial) -> StoredKey {
    use identity_domain::secret::{HeldSecret, SecretRef};

    key.try_map_secret(|_| {
        Ok::<_, std::convert::Infallible>(HeldSecret::new(SecretRef::generate(), None))
    })
    .unwrap_or_else(|never| match never {})
}
