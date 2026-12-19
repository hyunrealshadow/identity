use std::{collections::HashMap, sync::Arc};

use domain::secret::{
    HeldSecret, HoldsSecret, KekId, Sealed, SealedSecret, SecretError, SecretExpectation,
    SecretOwner, SecretPurpose, SecretRef, SecretScheme, SecretValue,
    format::{KEY_SIZE, NONCE_SIZE, TAG_SIZE, WRAPPED_DEK_SIZE, content_aad, wrap_aad},
};
use uuid::{Builder, Uuid};
use zeroize::Zeroizing;

/// Authenticated encryption under a caller-supplied key and nonce.
pub trait SecretCipher: Send + Sync {
    fn encrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError>;

    /// Fails with [`SecretError::Corrupt`] when authentication fails.
    fn decrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SecretError>;
}

/// The key encryption keys this instance holds. It wraps and unwraps DEKs and
/// never hands out a key encryption key, so a remote key service can stand in.
pub trait KeyEncryptionKeyRing: Send + Sync {
    /// The key new secrets are wrapped with.
    fn active(&self) -> &KekId;

    /// Keys being retired: they still open what they wrapped, and the
    /// secrets they wrap are to be rewrapped with the active key.
    fn retired(&self) -> &[KekId];

    /// Whether this instance holds the key `kid`.
    fn holds(&self, kid: &KekId) -> bool;

    fn wrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        dek: &[u8; KEY_SIZE],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError>;

    /// Fails with [`SecretError::KeyUnavailable`] for a key this instance does
    /// not hold and [`SecretError::Corrupt`] when authentication fails.
    fn unwrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_SIZE]>, SecretError>;
}

/// The system random source. A failure stops the operation.
pub trait SecretRandom: Send + Sync {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), SecretError>;
}

/// Seals secrets for their owners and opens them for callers that know which
/// owner and purpose they expect.
pub struct SecretSealer {
    kek: Arc<dyn KeyEncryptionKeyRing>,
    cipher: Arc<dyn SecretCipher>,
    random: Arc<dyn SecretRandom>,
}

impl SecretSealer {
    pub fn new(
        kek: Arc<dyn KeyEncryptionKeyRing>,
        cipher: Arc<dyn SecretCipher>,
        random: Arc<dyn SecretRandom>,
    ) -> Self {
        Self {
            kek,
            cipher,
            random,
        }
    }

    #[must_use]
    pub fn active_kid(&self) -> &KekId {
        self.kek.active()
    }

    /// The keys whose secrets are to be rewrapped with the active key.
    #[must_use]
    pub fn retired_kids(&self) -> &[KekId] {
        self.kek.retired()
    }

    /// Whether this instance can open what `kid` wrapped.
    #[must_use]
    pub fn holds_kid(&self, kid: &KekId) -> bool {
        self.kek.holds(kid)
    }

    /// Seals `plaintext` as a new secret of `owner` under a fresh reference,
    /// DEK and nonces, wrapped with the active key encryption key.
    pub fn seal(
        &self,
        owner: SecretOwner,
        purpose: SecretPurpose,
        plaintext: &[u8],
    ) -> Result<SealedSecret, SecretError> {
        if purpose.owner_kind() != owner.kind {
            return Err(SecretError::OwnerMismatch);
        }
        let mut reference = [0_u8; 16];
        self.random.fill(&mut reference)?;
        let reference = SecretRef::from_uuid(Builder::from_random_bytes(reference).into_uuid());
        let mut dek = Zeroizing::new([0_u8; KEY_SIZE]);
        self.random.fill(dek.as_mut())?;
        let dek_nonce = self.nonce()?;
        let nonce = self.nonce()?;

        let scheme = SecretScheme::CURRENT;
        let kid = self.kek.active().clone();
        let wrapped_dek =
            self.kek
                .wrap(&kid, &dek_nonce, &dek, &wrap_aad(scheme, reference, &kid))?;
        let ciphertext = self.cipher.encrypt(
            &dek,
            &nonce,
            plaintext,
            &content_aad(scheme, reference, owner, purpose),
        )?;
        Ok(SealedSecret {
            reference,
            owner,
            purpose,
            scheme,
            kid,
            wrapped_dek,
            dek_nonce,
            nonce,
            ciphertext,
        })
    }

    /// Opens a loaded secret after checking it is exactly the one expected.
    pub fn open(
        &self,
        expected: &SecretExpectation,
        sealed: &SealedSecret,
    ) -> Result<SecretValue, SecretError> {
        expected.check(sealed)?;
        let dek = self.unwrap_dek(sealed)?;
        if sealed.ciphertext.len() < TAG_SIZE {
            return Err(SecretError::Corrupt);
        }
        let plaintext = self.cipher.decrypt(
            &dek,
            &sealed.nonce,
            &sealed.ciphertext,
            &content_aad(
                sealed.scheme,
                sealed.reference,
                sealed.owner,
                sealed.purpose,
            ),
        )?;
        Ok(SecretValue::new(plaintext))
    }

    /// Seals the secrets of `record`, a record to be stored as `owner_oid`.
    pub fn seal_record<R: HoldsSecret<String>>(
        &self,
        owner_oid: Uuid,
        record: R,
    ) -> Result<Sealed<R>, SecretError> {
        record.try_map_secrets(|purpose, secret| {
            self.seal(purpose.owner(owner_oid), purpose, secret.as_bytes())
        })
    }

    /// Opens the secrets of `stored`, a record read back from storage as
    /// `owner_oid`. Each must be the secret this record references, for this
    /// owner and the purpose it holds it for.
    pub fn open_record<R: HoldsSecret<HeldSecret>>(
        &self,
        owner_oid: Uuid,
        stored: R,
    ) -> Result<R::Holding<String>, SecretError> {
        stored.try_map_secrets(|purpose, held| {
            let sealed = held.sealed.as_ref().ok_or(SecretError::NotFound)?;
            let expectation = held.expectation(purpose.owner(owner_oid), purpose);
            Ok(self.open(&expectation, sealed)?.expose_str()?.to_owned())
        })
    }

    /// Opens each expected secret from `loaded`, in the order expected. Every
    /// expectation is checked on its own, so the same reference expected under
    /// two owners opens for at most one of them; an expectation with no loaded
    /// secret fails with [`SecretError::NotFound`].
    #[must_use]
    pub fn open_many(
        &self,
        expected: &[SecretExpectation],
        loaded: &[SealedSecret],
    ) -> Vec<Result<SecretValue, SecretError>> {
        let by_reference: HashMap<SecretRef, &SealedSecret> = loaded
            .iter()
            .map(|sealed| (sealed.reference, sealed))
            .collect();
        expected
            .iter()
            .map(|expectation| {
                by_reference
                    .get(&expectation.reference)
                    .ok_or(SecretError::NotFound)
                    .and_then(|sealed| self.open(expectation, sealed))
            })
            .collect()
    }

    /// Rewraps the DEK of a secret held under another key with the active key
    /// encryption key and a fresh nonce. The content is left as it is. Returns
    /// `None` when the secret already uses the active key.
    pub fn rewrap(&self, sealed: &SealedSecret) -> Result<Option<SealedSecret>, SecretError> {
        let active = self.kek.active();
        if &sealed.kid == active {
            return Ok(None);
        }
        let dek = self.unwrap_dek(sealed)?;
        let dek_nonce = self.nonce()?;
        let wrapped_dek = self.kek.wrap(
            active,
            &dek_nonce,
            &dek,
            &wrap_aad(sealed.scheme, sealed.reference, active),
        )?;
        Ok(Some(SealedSecret {
            kid: active.clone(),
            wrapped_dek,
            dek_nonce,
            ..sealed.clone()
        }))
    }

    fn unwrap_dek(&self, sealed: &SealedSecret) -> Result<Zeroizing<[u8; KEY_SIZE]>, SecretError> {
        match sealed.scheme {
            SecretScheme::XChaCha20Poly1305Envelope1 => {}
        }
        if sealed.wrapped_dek.len() != WRAPPED_DEK_SIZE {
            return Err(SecretError::Corrupt);
        }
        self.kek.unwrap(
            &sealed.kid,
            &sealed.dek_nonce,
            &sealed.wrapped_dek,
            &wrap_aad(sealed.scheme, sealed.reference, &sealed.kid),
        )
    }

    fn nonce(&self) -> Result<[u8; NONCE_SIZE], SecretError> {
        let mut nonce = [0_u8; NONCE_SIZE];
        self.random.fill(&mut nonce)?;
        Ok(nonce)
    }
}

#[cfg(test)]
mod tests {
    use domain::{
        key::{AsymmetricKeyData, KeyData, SymmetricKeyAlgorithm, SymmetricKeyData},
        secret::{HeldSecret, HoldsSecret, SecretError},
    };
    use uuid::Uuid;

    use crate::secret::testing::{stored, test_sealer};

    fn records() -> [KeyData; 2] {
        [
            KeyData::Asymmetric(AsymmetricKeyData {
                public_key: "public".to_owned(),
                private_key: "private".to_owned(),
                certificate: None,
            }),
            KeyData::Symmetric(SymmetricKeyData {
                key: "symmetric".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
        ]
    }

    #[test]
    fn a_sealed_record_opens_as_itself_for_the_oid_it_was_stored_as() {
        let sealer = test_sealer();
        for record in records() {
            let oid = Uuid::new_v4();
            let stored = stored(&sealer, oid, record.clone());

            assert_eq!(sealer.open_record(oid, stored).unwrap(), record);
        }
    }

    #[test]
    fn a_sealed_record_does_not_open_as_another_owner() {
        let sealer = test_sealer();
        for record in records() {
            let stored = stored(&sealer, Uuid::new_v4(), record);

            assert_eq!(
                sealer.open_record(Uuid::new_v4(), stored),
                Err(SecretError::OwnerMismatch)
            );
        }
    }

    #[test]
    fn a_record_whose_secret_was_not_found_does_not_open() {
        let sealer = test_sealer();
        let oid = Uuid::new_v4();
        let [record, _] = records();
        let missing = stored(&sealer, oid, record)
            .try_map_secrets(|_, held| Ok::<_, SecretError>(HeldSecret::new(held.reference, None)))
            .unwrap();

        assert_eq!(sealer.open_record(oid, missing), Err(SecretError::NotFound));
    }
}
