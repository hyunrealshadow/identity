use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use identity_application::{
    error::AppError,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider, RuntimeSigningKey},
    observability::{BusinessEvent, EventValue, event_sink},
    openid_connect::provider::SigningAlgorithmDetector,
    setting::runtime::RefreshableSetting,
};
use identity_domain::key::{DataProtectionKeyRing, JwkAlgorithm, KeyData, KeyRepository};
use sea_orm::DatabaseConnection;

use super::cache::ReloadableCache;
use crate::{
    crypto::signing_algorithm::SigningAlgorithmDetectorImpl,
    database::repository::key::PgKeyRepository,
};

pub struct CachedRuntimeKeyRingProvider {
    key_repo: Arc<dyn KeyRepository>,
    signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    cache: ReloadableCache<RuntimeKeyRing>,
}

impl CachedRuntimeKeyRingProvider {
    pub async fn new(db: DatabaseConnection) -> Result<Self, AppError> {
        let provider = Self::from_repository(
            Arc::new(PgKeyRepository::new(db)),
            Arc::new(SigningAlgorithmDetectorImpl),
        );
        provider.refresh().await?;
        Ok(provider)
    }

    fn from_repository(
        key_repo: Arc<dyn KeyRepository>,
        signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    ) -> Self {
        Self {
            key_repo,
            signing_algorithm_detector,
            cache: ReloadableCache::new(RuntimeKeyRing::new(
                DataProtectionKeyRing::new(vec![]),
                None,
            )),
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
            for binding in self.key_repo.list_active_jwks().await? {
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
                    if let Some(binding) =
                        bindings.get(&(key.descriptor.oid, JwkAlgorithm::from(algorithm)))
                    {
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
            DataProtectionKeyRing::new(symmetric_keys),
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
        AsymmetricKeyData, CreateKeyJwkInput, CreateKeyTransaction, JwaSigningAlgorithm,
        JwkAlgorithm, KeyData, KeyDescriptor, KeyFilter, KeyJwk, KeyJwkOid, KeyOid, KeyPageData,
        KeyQuery, KeyRepository, KeyRepositoryError, KeyRotationResult, KeyType, KeyUse,
        KeyWithMaterial, PublicJwk, RevokeKeyTransaction, RotateKeyTransaction, RotationMaterial,
        SymmetricKeyAlgorithm, SymmetricKeyData,
    };
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::CachedRuntimeKeyRingProvider;

    struct StubKeyRepository {
        symmetric: Vec<KeyWithMaterial>,
        asymmetric: Vec<KeyWithMaterial>,
        active: Mutex<Vec<KeyJwk>>,
        list_calls: AtomicUsize,
    }

    #[async_trait]
    impl KeyRepository for StubKeyRepository {
        async fn find_by_oid(
            &self,
            _oid: KeyOid,
        ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
            Ok(None)
        }

        async fn list_active_asymmetric(&self) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
            Ok(self.asymmetric.clone())
        }

        async fn list_decryptable_symmetric(
            &self,
        ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
            Ok(self.symmetric.clone())
        }

        async fn create(
            &self,
            _data: &KeyData,
            _expires_at: Option<Timestamp>,
        ) -> Result<KeyWithMaterial, KeyRepositoryError> {
            unreachable!()
        }

        async fn update_certificate_by_oid(
            &self,
            _oid: KeyOid,
            _certificate_pem: &str,
        ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
            unreachable!()
        }

        async fn revoke_by_oid(
            &self,
            _oid: KeyOid,
            _revoked_at: Timestamp,
        ) -> Result<Option<KeyWithMaterial>, KeyRepositoryError> {
            unreachable!()
        }

        async fn create_jwk_batch(
            &self,
            _inputs: Vec<CreateKeyJwkInput>,
        ) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
            unreachable!()
        }

        async fn list_active_jwks(&self) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
            self.list_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.active.lock().unwrap().clone())
        }

        async fn find_active_jwk_by_key_oid_and_algorithm(
            &self,
            _key_oid: KeyOid,
            _algorithm: JwaSigningAlgorithm,
        ) -> Result<Option<KeyJwk>, KeyRepositoryError> {
            panic!("key ring refresh must batch JWK lookup via list_active_jwks");
        }

        async fn delete_jwks_by_key_oid(&self, _key_oid: KeyOid) -> Result<(), KeyRepositoryError> {
            unreachable!()
        }

        async fn count(
            &self,
            _filter: KeyFilter,
            _now: Timestamp,
        ) -> Result<u64, KeyRepositoryError> {
            unreachable!()
        }

        async fn list(&self, _query: KeyQuery) -> Result<KeyPageData, KeyRepositoryError> {
            unreachable!()
        }

        async fn find(&self, _oid: KeyOid) -> Result<Option<KeyDescriptor>, KeyRepositoryError> {
            unreachable!()
        }

        async fn create_managed(
            &self,
            _transaction: CreateKeyTransaction,
        ) -> Result<KeyDescriptor, KeyRepositoryError> {
            unreachable!()
        }

        async fn rotate(
            &self,
            _transaction: RotateKeyTransaction,
        ) -> Result<KeyRotationResult, KeyRepositoryError> {
            unreachable!()
        }

        async fn revoke_managed(
            &self,
            _transaction: RevokeKeyTransaction,
        ) -> Result<KeyDescriptor, KeyRepositoryError> {
            unreachable!()
        }

        async fn list_due_for_rotation(
            &self,
            _now: Timestamp,
        ) -> Result<Vec<KeyWithMaterial>, KeyRepositoryError> {
            unreachable!()
        }

        async fn rotate_if_due(
            &self,
            _previous_oid: KeyOid,
            _material: RotationMaterial,
            _now: Timestamp,
        ) -> Result<bool, KeyRepositoryError> {
            unreachable!()
        }
    }

    struct StubDetector;

    impl SigningAlgorithmDetector for StubDetector {
        fn detect(&self, _key: &KeyWithMaterial) -> Vec<JwaSigningAlgorithm> {
            vec![JwaSigningAlgorithm::Rs256, JwaSigningAlgorithm::Ps256]
        }
    }

    fn asymmetric_key(created_at: Timestamp) -> KeyWithMaterial {
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Asymmetric,
                key_use: KeyUse::Signing,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at,
                expires_at: Some(created_at + SignedDuration::from_hours(24 * 30)),
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: KeyData::Asymmetric(AsymmetricKeyData {
                public_key: "pub".to_owned(),
                private_key: "priv".to_owned(),
                certificate: None,
            }),
        }
    }

    fn symmetric_key(created_at: Timestamp) -> KeyWithMaterial {
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Symmetric,
                key_use: KeyUse::Encryption,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at,
                expires_at: Some(created_at + SignedDuration::from_hours(24 * 30)),
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: KeyData::Symmetric(SymmetricKeyData {
                key: "sym-key".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
        }
    }

    fn jwk_binding(key_oid: KeyOid, algorithm: JwaSigningAlgorithm) -> KeyJwk {
        let oid = Uuid::new_v4();
        KeyJwk {
            oid: KeyJwkOid::from_uuid(oid),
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
        let first_binding = jwk_binding(first_asym.descriptor.oid, JwaSigningAlgorithm::Rs256);
        let second_binding = jwk_binding(second_asym.descriptor.oid, JwaSigningAlgorithm::Ps256);

        let key_repo = Arc::new(StubKeyRepository {
            symmetric: vec![symmetric_key(now)],
            asymmetric: vec![first_asym.clone(), second_asym.clone()],
            active: Mutex::new(vec![first_binding.clone(), second_binding.clone()]),
            list_calls: AtomicUsize::new(0),
        });

        let provider =
            CachedRuntimeKeyRingProvider::from_repository(key_repo.clone(), Arc::new(StubDetector));
        provider.refresh().await.unwrap();
        let first_ring = provider.current_value();
        assert_eq!(key_repo.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            first_ring.signing_key().map(|k| k.key_id.as_str()),
            Some(
                identity_domain::openid_connect::identifier::key_id(first_binding.oid.as_uuid())
                    .as_str()
            )
        );

        // Unchanged key material must not replace the ArcSwap value.
        provider.refresh().await.unwrap();
        let same_ring = provider.current_value();
        assert_eq!(key_repo.list_calls.load(Ordering::SeqCst), 2);
        assert!(Arc::ptr_eq(&first_ring, &same_ring));

        // When the first key's active binding disappears, the second key is picked up.
        *key_repo.active.lock().unwrap() = vec![second_binding.clone()];
        provider.refresh().await.unwrap();
        let next_ring = provider.current_value();
        assert!(!Arc::ptr_eq(&first_ring, &next_ring));
        assert_eq!(
            next_ring.signing_key().map(|k| k.key_id.as_str()),
            Some(
                identity_domain::openid_connect::identifier::key_id(second_binding.oid.as_uuid())
                    .as_str()
            )
        );
    }
}
