use std::{io::Error, sync::Arc};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use identity_domain::key::{
    DataProtectionError, KeyData, KeyOid, KeyWithMaterial, ProtectedPayload, Purpose,
};
use jiff::Timestamp;
use sha2::Sha256;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::key::runtime::RuntimeKeyRingProvider;

pub const DATA_PROTECTION_KEY_SIZE: usize = 32;

pub trait DataProtectionCipher: Send + Sync {
    fn encrypt(
        &self,
        key: &[u8; DATA_PROTECTION_KEY_SIZE],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<([u8; 24], Vec<u8>), DataProtectionError>;

    fn decrypt(
        &self,
        key: &[u8; DATA_PROTECTION_KEY_SIZE],
        nonce: &[u8; 24],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, DataProtectionError>;
}

#[async_trait]
pub trait DataProtector: Send + Sync {
    async fn protect(&self, purpose: &str, plaintext: &[u8])
    -> Result<String, DataProtectionError>;
    async fn unprotect(&self, purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError>;

    async fn protect_many(
        &self,
        purpose: &str,
        plaintexts: &[Vec<u8>],
    ) -> Result<Vec<String>, DataProtectionError> {
        let mut tokens = Vec::with_capacity(plaintexts.len());
        for plaintext in plaintexts {
            tokens.push(self.protect(purpose, plaintext).await?);
        }
        Ok(tokens)
    }
}

pub struct DataProtectorImpl {
    key_ring_provider: Arc<dyn RuntimeKeyRingProvider>,
    cipher: Arc<dyn DataProtectionCipher>,
}

impl DataProtectorImpl {
    pub fn new(
        key_ring_provider: Arc<dyn RuntimeKeyRingProvider>,
        cipher: Arc<dyn DataProtectionCipher>,
    ) -> Self {
        Self {
            key_ring_provider,
            cipher,
        }
    }

    fn protection_context(&self, purpose: &str) -> Result<ProtectionContext, DataProtectionError> {
        let key_ring = self.key_ring_provider.current_value();
        let ring = key_ring.data_protection();
        let key = ring
            .encrypting_key(Timestamp::now())
            .ok_or(DataProtectionError::KeyRingEmpty)?;
        let master_key = decode_master_key(key)?;
        let purpose = Purpose::new(purpose);
        Ok(ProtectionContext {
            key_id: key.descriptor.oid,
            subkey: derive_subkey(&master_key, &purpose.hkdf_info()),
            purpose_hash: purpose.hash_prefix(),
        })
    }

    fn protect_with_context(
        &self,
        context: &ProtectionContext,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        let aad =
            ProtectedPayload::new(context.key_id, [0u8; 24], vec![]).aad(&context.purpose_hash);
        let (nonce, ciphertext) = self.cipher.encrypt(&context.subkey, plaintext, &aad)?;
        Ok(ProtectedPayload::new(context.key_id, nonce, ciphertext).encode())
    }
}

struct ProtectionContext {
    key_id: KeyOid,
    subkey: [u8; DATA_PROTECTION_KEY_SIZE],
    purpose_hash: [u8; 8],
}

#[async_trait]
impl DataProtector for DataProtectorImpl {
    async fn protect(
        &self,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        let context = self.protection_context(purpose)?;
        self.protect_with_context(&context, plaintext)
    }

    async fn unprotect(&self, purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError> {
        let payload = ProtectedPayload::decode(token).map_err(|reason| {
            debug!(reason, "failed to decode protected payload");
            DataProtectionError::InvalidProtectedPayload
        })?;

        let purpose = Purpose::new(purpose);
        let purpose_hash = purpose.hash_prefix();
        let aad = payload.aad(&purpose_hash);

        let key_ring = self.key_ring_provider.current_value();
        let ring = key_ring.data_protection();

        let key = ring.decrypting_key(&payload.key_id).ok_or_else(|| {
            warn!(key_id = %Uuid::from(payload.key_id), "key not found for decryption");
            DataProtectionError::InvalidProtectedPayload
        })?;

        if key.descriptor.revoked_at.is_some() {
            warn!(key_id = %Uuid::from(payload.key_id), "key has been revoked");
            return Err(DataProtectionError::InvalidProtectedPayload);
        }

        let master_key = decode_master_key(key)?;
        let subkey = derive_subkey(&master_key, &purpose.hkdf_info());

        self.cipher
            .decrypt(&subkey, &payload.nonce, &payload.ciphertext, &aad)
            .map_err(|_| {
                debug!("decryption failed for protected payload");
                DataProtectionError::InvalidProtectedPayload
            })
    }

    async fn protect_many(
        &self,
        purpose: &str,
        plaintexts: &[Vec<u8>],
    ) -> Result<Vec<String>, DataProtectionError> {
        if plaintexts.is_empty() {
            return Ok(Vec::new());
        }
        let context = self.protection_context(purpose)?;
        plaintexts
            .iter()
            .map(|plaintext| self.protect_with_context(&context, plaintext))
            .collect()
    }
}

fn decode_master_key(
    key: &KeyWithMaterial,
) -> Result<[u8; DATA_PROTECTION_KEY_SIZE], DataProtectionError> {
    let KeyData::Symmetric(sym_data) = &key.data else {
        return Err(DataProtectionError::Internal(Box::new(Error::other(
            "expected symmetric key",
        ))));
    };

    let raw = STANDARD
        .decode(&sym_data.key)
        .map_err(|e| DataProtectionError::Internal(Box::new(e)))?;

    if raw.len() != DATA_PROTECTION_KEY_SIZE {
        return Err(DataProtectionError::Internal(Box::new(Error::other(
            format!(
                "expected {}-byte key, got {}",
                DATA_PROTECTION_KEY_SIZE,
                raw.len()
            ),
        ))));
    }

    let mut out = [0u8; DATA_PROTECTION_KEY_SIZE];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn derive_subkey(master_key: &[u8], info: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(None, master_key);
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .expect("32-byte HKDF expand never fails");
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use identity_domain::key::{
        DataProtectionError, DataProtectionKeyRing, KeyData, KeyDescriptor, KeyOid, KeyType,
        KeyUse, KeyWithMaterial, ProtectedPayload,
        material::{SymmetricKeyAlgorithm, SymmetricKeyData},
    };
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::{DATA_PROTECTION_KEY_SIZE, DataProtectionCipher, DataProtector, DataProtectorImpl};
    use crate::{
        error::AppError,
        key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider},
    };

    struct TestCipher;

    impl DataProtectionCipher for TestCipher {
        fn encrypt(
            &self,
            key: &[u8; DATA_PROTECTION_KEY_SIZE],
            plaintext: &[u8],
            aad: &[u8],
        ) -> Result<([u8; 24], Vec<u8>), DataProtectionError> {
            let mut ciphertext = plaintext.to_vec();
            ciphertext.extend_from_slice(&tag(key, aad));
            Ok(([0u8; 24], ciphertext))
        }

        fn decrypt(
            &self,
            key: &[u8; DATA_PROTECTION_KEY_SIZE],
            _nonce: &[u8; 24],
            ciphertext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, DataProtectionError> {
            let expected = tag(key, aad);
            if ciphertext.len() < expected.len() {
                return Err(DataProtectionError::InvalidProtectedPayload);
            }
            let split_at = ciphertext.len() - expected.len();
            if ciphertext[split_at..] != expected {
                return Err(DataProtectionError::InvalidProtectedPayload);
            }
            Ok(ciphertext[..split_at].to_vec())
        }
    }

    fn tag(key: &[u8; DATA_PROTECTION_KEY_SIZE], aad: &[u8]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        for (index, byte) in key.iter().chain(aad.iter()).enumerate() {
            tag[index % 4] ^= byte;
        }
        tag
    }

    fn test_cipher() -> Arc<dyn DataProtectionCipher> {
        Arc::new(TestCipher)
    }

    struct MockKeyRingProvider {
        value: Arc<RuntimeKeyRing>,
    }

    impl MockKeyRingProvider {
        fn new(keys: Vec<KeyWithMaterial>) -> Self {
            Self {
                value: Arc::new(RuntimeKeyRing::new(DataProtectionKeyRing::new(keys), None)),
            }
        }
    }

    #[async_trait]
    impl RuntimeKeyRingProvider for MockKeyRingProvider {
        fn current_value(&self) -> Arc<RuntimeKeyRing> {
            Arc::clone(&self.value)
        }

        async fn refresh_value(&self) -> Result<(), AppError> {
            Ok(())
        }
    }

    fn make_symmetric_key(
        created: Timestamp,
        expires: Option<Timestamp>,
        revoked: Option<Timestamp>,
    ) -> KeyWithMaterial {
        make_symmetric_key_with_id(Uuid::new_v4(), created, expires, revoked)
    }

    fn make_symmetric_key_with_id(
        id: Uuid,
        created: Timestamp,
        expires: Option<Timestamp>,
        revoked: Option<Timestamp>,
    ) -> KeyWithMaterial {
        let raw_key = STANDARD.encode([0x42u8; 32]);
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::from_uuid(id),
                key_type: KeyType::Symmetric,
                key_use: KeyUse::DataProtection,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at: created,
                expires_at: expires,
                rotated_at: None,
                revoked_at: revoked,
                updated_at: None,
            },
            data: KeyData::Symmetric(SymmetricKeyData {
                key: raw_key,
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
        }
    }

    #[tokio::test]
    async fn protect_unprotect_roundtrip() {
        let now = Timestamp::now();
        let key = make_symmetric_key(now, Some(now + SignedDuration::from_hours(1)), None);
        let provider = Arc::new(MockKeyRingProvider::new(vec![key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let plaintext = b"secret session data";
        let token = protector.protect("session", plaintext).await.unwrap();
        let decrypted = protector.unprotect("session", &token).await.unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn protect_many_uses_one_context_and_produces_independent_tokens() {
        let now = Timestamp::now();
        let key = make_symmetric_key(now, Some(now + SignedDuration::from_hours(1)), None);
        let provider = Arc::new(MockKeyRingProvider::new(vec![key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());
        let plaintexts = vec![b"first".to_vec(), b"second".to_vec()];

        let tokens = protector
            .protect_many("graphql:cursor:session", &plaintexts)
            .await
            .unwrap();

        assert_eq!(tokens.len(), 2);
        assert_ne!(tokens[0], tokens[1]);
        for (token, plaintext) in tokens.iter().zip(&plaintexts) {
            assert_eq!(
                protector
                    .unprotect("graphql:cursor:session", token)
                    .await
                    .unwrap(),
                *plaintext
            );
        }
        assert!(matches!(
            protector
                .unprotect("graphql:cursor:other", &tokens[0])
                .await,
            Err(DataProtectionError::InvalidProtectedPayload)
        ));
    }

    #[tokio::test]
    async fn wrong_purpose_fails() {
        let now = Timestamp::now();
        let key = make_symmetric_key(now, Some(now + SignedDuration::from_hours(1)), None);
        let provider = Arc::new(MockKeyRingProvider::new(vec![key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let plaintext = b"secret";
        let token = protector.protect("session", plaintext).await.unwrap();
        let result = protector.unprotect("csrf", &token).await;

        assert!(matches!(
            result,
            Err(DataProtectionError::InvalidProtectedPayload)
        ));
    }

    #[tokio::test]
    async fn revoked_key_cannot_encrypt() {
        let now = Timestamp::now();
        let key = make_symmetric_key(
            now - SignedDuration::from_hours(1),
            Some(now + SignedDuration::from_hours(1)),
            Some(now),
        );
        let provider = Arc::new(MockKeyRingProvider::new(vec![key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let result = protector.protect("session", b"secret").await;
        assert!(matches!(result, Err(DataProtectionError::KeyRingEmpty)));
    }

    #[tokio::test]
    async fn expired_key_cannot_encrypt_but_can_decrypt() {
        // Test that an expired key cannot encrypt but CAN still decrypt data it encrypted earlier
        let now = Timestamp::now();
        let key_id = Uuid::new_v4();

        // Step 1: Create a valid key (no expiry) and encrypt data
        let valid_key = make_symmetric_key_with_id(key_id, now, None, None);
        let provider = Arc::new(MockKeyRingProvider::new(vec![valid_key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let plaintext = b"secret";
        let token = protector.protect("session", plaintext).await.unwrap();

        // Step 2: Same key but expired - should still be able to decrypt
        let expired_key = make_symmetric_key_with_id(
            key_id,
            now - SignedDuration::from_hours(2),
            Some(now - SignedDuration::from_hours(1)),
            None,
        );
        let expired_provider = Arc::new(MockKeyRingProvider::new(vec![expired_key]));
        let expired_protector = DataProtectorImpl::new(expired_provider, test_cipher());

        assert!(matches!(
            expired_protector.protect("session", plaintext).await,
            Err(DataProtectionError::KeyRingEmpty)
        ));

        let decrypted = expired_protector
            .unprotect("session", &token)
            .await
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[tokio::test]
    async fn rotated_key_encrypts_new_tokens_and_decrypts_old_tokens() {
        let now = Timestamp::now();
        let previous = make_symmetric_key(now - SignedDuration::from_hours(24 * 60), None, None);
        let original = DataProtectorImpl::new(
            Arc::new(MockKeyRingProvider::new(vec![previous.clone()])),
            test_cipher(),
        );
        let old_token = original.protect("refresh-token", b"old").await.unwrap();

        let mut successor =
            make_symmetric_key(now, Some(now + SignedDuration::from_hours(24 * 90)), None);
        let KeyData::Symmetric(next_data) = &mut successor.data else {
            unreachable!()
        };
        next_data.key = STANDARD.encode([0x24u8; 32]);
        let mut previous = previous;
        previous.descriptor.expires_at = Some(now - SignedDuration::from_secs(1));
        let rotated = DataProtectorImpl::new(
            Arc::new(MockKeyRingProvider::new(vec![previous, successor.clone()])),
            test_cipher(),
        );

        let new_token = rotated.protect("refresh-token", b"new").await.unwrap();
        assert_eq!(
            ProtectedPayload::decode(&new_token).unwrap().key_id,
            successor.descriptor.oid
        );
        assert_eq!(
            rotated
                .unprotect("refresh-token", &old_token)
                .await
                .unwrap(),
            b"old"
        );
    }

    #[tokio::test]
    async fn no_active_key_returns_key_ring_empty() {
        let now = Timestamp::now();
        let expired = make_symmetric_key(
            now - SignedDuration::from_hours(2),
            Some(now - SignedDuration::from_hours(1)),
            None,
        );
        let provider = Arc::new(MockKeyRingProvider::new(vec![expired]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let result = protector.protect("session", b"test").await;
        assert!(matches!(result, Err(DataProtectionError::KeyRingEmpty)));
    }

    #[tokio::test]
    async fn tampered_token_fails() {
        let now = Timestamp::now();
        let key = make_symmetric_key(now, Some(now + SignedDuration::from_hours(1)), None);
        let provider = Arc::new(MockKeyRingProvider::new(vec![key]));
        let protector = DataProtectorImpl::new(provider, test_cipher());

        let plaintext = b"secret";
        let mut token = protector.protect("session", plaintext).await.unwrap();
        let mut chars: Vec<char> = token.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        token = chars.into_iter().collect();

        let result = protector.unprotect("session", &token).await;
        assert!(matches!(
            result,
            Err(DataProtectionError::InvalidProtectedPayload)
        ));
    }
}
