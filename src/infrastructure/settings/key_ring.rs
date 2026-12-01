use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use identity_application::{
    error::AppError,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider, RuntimeSigningKey},
    observability::{BusinessEvent, EventValue, event_sink},
    openid_connect::provider::SigningAlgorithmDetector,
    setting::runtime::RefreshableSetting,
};
use identity_domain::{
    data_protection::KeyRing,
    key::{JwkAlgorithm, KeyData, KeyJwkRepository, repository::KeyRepository},
};
use sea_orm::DatabaseConnection;

use super::cache::ReloadableCache;
use crate::{
    crypto::signing_algorithm::SigningAlgorithmDetectorImpl,
    database::repository::{key::KeyRepositoryImpl, key_jwk::KeyJwkRepositoryImpl},
};

pub struct CachedRuntimeKeyRingProvider {
    key_repo: Arc<dyn KeyRepository>,
    key_jwk_repo: Arc<dyn KeyJwkRepository>,
    signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    cache: ReloadableCache<RuntimeKeyRing>,
}

impl CachedRuntimeKeyRingProvider {
    pub async fn new(db: DatabaseConnection) -> Result<Self, AppError> {
        let provider = Self::from_repositories(
            Arc::new(KeyRepositoryImpl::new(db.clone())),
            Arc::new(KeyJwkRepositoryImpl::new(db)),
            Arc::new(SigningAlgorithmDetectorImpl),
        );
        provider.refresh().await?;
        Ok(provider)
    }

    fn from_repositories(
        key_repo: Arc<dyn KeyRepository>,
        key_jwk_repo: Arc<dyn KeyJwkRepository>,
        signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    ) -> Self {
        Self {
            key_repo,
            key_jwk_repo,
            signing_algorithm_detector,
            cache: ReloadableCache::new(RuntimeKeyRing::new(KeyRing::new(vec![]), None)),
        }
    }

    async fn load(&self) -> Result<RuntimeKeyRing, AppError> {
        let symmetric_keys = self.key_repo.list_decryptable_symmetric().await?;
        let asymmetric_keys = self.key_repo.list_active_asymmetric().await?;
        let mut signing_key = None;

        let has_asymmetric = asymmetric_keys
            .iter()
            .any(|key| matches!(key.data, KeyData::Asymmetric(_)));
        if has_asymmetric {
            let mut bindings = HashMap::new();
            for binding in self.key_jwk_repo.list_active().await? {
                bindings
                    .entry((binding.key_oid, binding.algorithm))
                    .or_insert(binding);
            }

            'outer: for key in asymmetric_keys {
                let KeyData::Asymmetric(data) = &key.data else {
                    continue;
                };
                // A key signs only with the algorithms it publishes a binding for.
                for algorithm in self.signing_algorithm_detector.detect(&key) {
                    if let Some(binding) = bindings.get(&(key.oid, JwkAlgorithm::from(algorithm))) {
                        signing_key = Some(RuntimeSigningKey {
                            key_id: identity_domain::openid_connect::identifier::key_id(
                                binding.oid,
                            ),
                            private_key_pem: data.private_key.clone(),
                            algorithm,
                        });
                        break 'outer;
                    }
                }
            }
        }

        Ok(RuntimeKeyRing::new(
            KeyRing::new(symmetric_keys),
            signing_key,
        ))
    }

    #[tracing::instrument(skip_all, name = "key.ring.refresh")]
    async fn refresh(&self) -> Result<(), AppError> {
        if let Some((previous, next)) = self.cache.refresh_with(|| self.load()).await? {
            let previous_signing_key = previous.signing_key().map(|key| key.key_id.as_str());
            let next_signing_key = next.signing_key().map(|key| key.key_id.as_str());
            if previous_signing_key != next_signing_key {
                let mut event = BusinessEvent::business("key.ring.changed").outcome("applied");
                if let Some(key_id) = next_signing_key {
                    event = event.attribute("key_id", EventValue::Text(key_id.to_owned()));
                }
                event_sink().emit(event);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl RuntimeKeyRingProvider for CachedRuntimeKeyRingProvider {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        self.cache.current()
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        self.refresh().await
    }
}

#[async_trait]
impl RefreshableSetting for CachedRuntimeKeyRingProvider {
    fn key(&self) -> &'static str {
        "runtime.key_ring"
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        self.refresh().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;
    use identity_application::{
        key::runtime::RuntimeKeyRingProvider, openid_connect::provider::SigningAlgorithmDetector,
    };
    use identity_domain::key::{
        AsymmetricKeyData, CreateKeyJwkInput, JwaSigningAlgorithm, JwkAlgorithm, Key, KeyData,
        KeyJwk, KeyJwkOid, KeyJwkRepository, KeyJwkRepositoryError, KeyOid, KeyType, PublicJwk,
        SymmetricKeyAlgorithm, SymmetricKeyData,
        repository::{KeyRepository, KeyRepositoryError},
    };
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::CachedRuntimeKeyRingProvider;

    struct StubKeyRepository {
        symmetric: Vec<Key>,
        asymmetric: Vec<Key>,
    }

    #[async_trait]
    impl KeyRepository for StubKeyRepository {
        async fn find_by_oid(&self, _oid: KeyOid) -> Result<Option<Key>, KeyRepositoryError> {
            Ok(None)
        }

        async fn list_active_asymmetric(&self) -> Result<Vec<Key>, KeyRepositoryError> {
            Ok(self.asymmetric.clone())
        }

        async fn list_decryptable_symmetric(&self) -> Result<Vec<Key>, KeyRepositoryError> {
            Ok(self.symmetric.clone())
        }

        async fn create(
            &self,
            _data: &KeyData,
            _expires_at: Option<Timestamp>,
        ) -> Result<Key, KeyRepositoryError> {
            unreachable!()
        }

        async fn update_certificate_by_oid(
            &self,
            _oid: KeyOid,
            _certificate_pem: &str,
        ) -> Result<Option<Key>, KeyRepositoryError> {
            unreachable!()
        }

        async fn revoke_by_oid(
            &self,
            _oid: KeyOid,
            _revoked_at: Timestamp,
        ) -> Result<Option<Key>, KeyRepositoryError> {
            unreachable!()
        }
    }

    struct StubKeyJwkRepository {
        active: Mutex<Vec<KeyJwk>>,
        list_calls: AtomicUsize,
    }

    #[async_trait]
    impl KeyJwkRepository for StubKeyJwkRepository {
        async fn create_batch(
            &self,
            _inputs: Vec<CreateKeyJwkInput>,
        ) -> Result<Vec<KeyJwk>, KeyJwkRepositoryError> {
            unreachable!()
        }

        async fn list_active(&self) -> Result<Vec<KeyJwk>, KeyJwkRepositoryError> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.active.lock().unwrap().clone())
        }

        async fn find_active_by_key_oid_and_algorithm(
            &self,
            _key_oid: KeyOid,
            _algorithm: JwaSigningAlgorithm,
        ) -> Result<Option<KeyJwk>, KeyJwkRepositoryError> {
            panic!("key ring refresh must batch JWK lookup via list_active");
        }

        async fn delete_by_key_oid(&self, _key_oid: KeyOid) -> Result<(), KeyJwkRepositoryError> {
            unreachable!()
        }
    }

    struct StubDetector;

    impl SigningAlgorithmDetector for StubDetector {
        fn detect(&self, _key: &Key) -> Vec<JwaSigningAlgorithm> {
            vec![JwaSigningAlgorithm::Rs256, JwaSigningAlgorithm::Ps256]
        }
    }

    fn asymmetric_key(created_at: Timestamp) -> Key {
        Key {
            oid: KeyOid(Uuid::new_v4()),
            r#type: KeyType::Asymmetric,
            data: KeyData::Asymmetric(AsymmetricKeyData {
                public_key: "pub".to_owned(),
                private_key: "priv".to_owned(),
                certificate: None,
            }),
            expires_at: Some(created_at + SignedDuration::from_hours(24 * 30)),
            revoked_at: None,
            created_at,
            updated_at: None,
        }
    }

    fn symmetric_key(created_at: Timestamp) -> Key {
        Key {
            oid: KeyOid(Uuid::new_v4()),
            r#type: KeyType::Symmetric,
            data: KeyData::Symmetric(SymmetricKeyData {
                key: "sym-key".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
            expires_at: Some(created_at + SignedDuration::from_hours(24 * 30)),
            revoked_at: None,
            created_at,
            updated_at: None,
        }
    }

    fn jwk_binding(key_oid: KeyOid, algorithm: JwaSigningAlgorithm) -> KeyJwk {
        let oid = Uuid::new_v4();
        KeyJwk {
            oid: KeyJwkOid(oid),
            key_oid,
            algorithm: JwkAlgorithm::from(algorithm),
            jwk: PublicJwk::Rsa {
                key_use: Some("sig".to_owned()),
                alg: Some(algorithm.as_str().to_owned()),
                kid: Some(identity_domain::openid_connect::identifier::key_id(oid)),
                n: "n".to_owned(),
                e: "AQAB".to_owned(),
                x5c: None,
                x5t: None,
                x5t_s256: None,
            },
            created_at: Timestamp::now(),
        }
    }

    #[tokio::test]
    async fn refresh_batches_jwk_lookup_skips_unchanged_and_tracks_binding_changes() {
        let now = Timestamp::now();
        let first_asym = asymmetric_key(now);
        let second_asym = asymmetric_key(now - SignedDuration::from_mins(5));
        let first_binding = jwk_binding(first_asym.oid, JwaSigningAlgorithm::Rs256);
        let second_binding = jwk_binding(second_asym.oid, JwaSigningAlgorithm::Ps256);

        let key_repo = Arc::new(StubKeyRepository {
            symmetric: vec![symmetric_key(now)],
            asymmetric: vec![first_asym.clone(), second_asym.clone()],
        });
        let jwk_repo = Arc::new(StubKeyJwkRepository {
            active: Mutex::new(vec![first_binding.clone(), second_binding.clone()]),
            list_calls: AtomicUsize::new(0),
        });

        let provider = CachedRuntimeKeyRingProvider::from_repositories(
            key_repo,
            jwk_repo.clone(),
            Arc::new(StubDetector),
        );
        provider.refresh().await.unwrap();
        let first_ring = provider.current_value();
        assert_eq!(jwk_repo.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            first_ring.signing_key().map(|k| k.key_id.as_str()),
            Some(identity_domain::openid_connect::identifier::key_id(first_binding.oid.0).as_str())
        );

        // Unchanged key material must not replace the ArcSwap value.
        provider.refresh().await.unwrap();
        let same_ring = provider.current_value();
        assert_eq!(jwk_repo.list_calls.load(Ordering::SeqCst), 2);
        assert!(Arc::ptr_eq(&first_ring, &same_ring));

        // When the first key's active binding disappears, the second key is picked up.
        *jwk_repo.active.lock().unwrap() = vec![second_binding.clone()];
        provider.refresh().await.unwrap();
        let next_ring = provider.current_value();
        assert!(!Arc::ptr_eq(&first_ring, &next_ring));
        assert_eq!(
            next_ring.signing_key().map(|k| k.key_id.as_str()),
            Some(
                identity_domain::openid_connect::identifier::key_id(second_binding.oid.0).as_str()
            )
        );
    }
}
