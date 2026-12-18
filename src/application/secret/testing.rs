//! A sealer for application tests. Its cipher is not encryption: it only
//! keeps sealed values unreadable at a glance and rejects any change to the
//! ciphertext, key, nonce or associated data, which is what tests of the
//! owners rely on. Cryptographic behaviour is tested with the real cipher in
//! the infrastructure crate.

use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
};

use domain::secret::{
    HeldSecret, HoldsSecret, KekId, Sealed, SealedSecret, SecretError, SecretRef, Stored,
    format::{KEY_SIZE, NONCE_SIZE, TAG_SIZE},
    held,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{KeyEncryptionKeyRing, SecretCipher, SecretRandom, SecretSealer};

/// A stored record whose secret was not found, for tests of code that reads
/// only a record's other parts.
pub(crate) fn stored_without_secret<R: HoldsSecret<String>>(record: R) -> Stored<R> {
    match record.try_map_secrets(|_, _| {
        Ok::<_, std::convert::Infallible>(HeldSecret::new(SecretRef::generate(), None))
    }) {
        Ok(stored) => stored,
        Err(never) => match never {},
    }
}

/// `record` sealed for `owner_oid` by `sealer`, as storage would read it back.
pub(crate) fn stored<R: HoldsSecret<String>>(
    sealer: &SecretSealer,
    owner_oid: Uuid,
    record: R,
) -> Stored<R>
where
    Sealed<R>: HoldsSecret<SealedSecret, Holding<HeldSecret> = Stored<R>>,
{
    held(
        sealer
            .seal_record(owner_oid, record)
            .expect("a test secret seals"),
    )
}

/// A sealer whose secrets only it can open.
pub(crate) fn test_sealer() -> Arc<SecretSealer> {
    Arc::new(SecretSealer::new(
        Arc::new(TestKeyRing::new("test")),
        Arc::new(TestCipher),
        Arc::new(TestRandom),
    ))
}

struct TestCipher;

fn tag(key: &[u8], nonce: &[u8], aad: &[u8], body: &[u8]) -> [u8; TAG_SIZE] {
    let mut tag = [0; TAG_SIZE];
    for (round, chunk) in tag.chunks_mut(8).enumerate() {
        let mut hasher = DefaultHasher::new();
        (round, key, nonce, aad, body).hash(&mut hasher);
        chunk.copy_from_slice(&hasher.finish().to_le_bytes());
    }
    tag
}

fn mask(key: &[u8], nonce: &[u8], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(index, byte)| byte ^ key[index % key.len()] ^ nonce[index % nonce.len()])
        .collect()
}

impl SecretCipher for TestCipher {
    fn encrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        let mut sealed = mask(key, nonce, plaintext);
        let tag = tag(key, nonce, aad, &sealed);
        sealed.extend_from_slice(&tag);
        Ok(sealed)
    }

    fn decrypt(
        &self,
        key: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let split = ciphertext
            .len()
            .checked_sub(TAG_SIZE)
            .ok_or(SecretError::Corrupt)?;
        let (body, found) = ciphertext.split_at(split);
        if tag(key, nonce, aad, body) != found {
            return Err(SecretError::Corrupt);
        }
        Ok(Zeroizing::new(mask(key, nonce, body)))
    }
}

struct TestKeyRing {
    kid: KekId,
    key: [u8; KEY_SIZE],
}

impl TestKeyRing {
    fn new(kid: &str) -> Self {
        Self {
            kid: KekId::new(kid).expect("a valid test key id"),
            key: [7; KEY_SIZE],
        }
    }
}

impl KeyEncryptionKeyRing for TestKeyRing {
    fn active(&self) -> &KekId {
        &self.kid
    }

    fn wrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        dek: &[u8; KEY_SIZE],
        aad: &[u8],
    ) -> Result<Vec<u8>, SecretError> {
        if kid != &self.kid {
            return Err(SecretError::KeyUnavailable);
        }
        TestCipher.encrypt(&self.key, nonce, dek, aad)
    }

    fn unwrap(
        &self,
        kid: &KekId,
        nonce: &[u8; NONCE_SIZE],
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_SIZE]>, SecretError> {
        if kid != &self.kid {
            return Err(SecretError::KeyUnavailable);
        }
        let dek = TestCipher.decrypt(&self.key, nonce, wrapped, aad)?;
        let dek: [u8; KEY_SIZE] = dek
            .as_slice()
            .try_into()
            .map_err(|_| SecretError::Corrupt)?;
        Ok(Zeroizing::new(dek))
    }
}

struct TestRandom;

impl SecretRandom for TestRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), SecretError> {
        for chunk in buffer.chunks_mut(16) {
            let bytes = Uuid::new_v4().into_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
