use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use identity_application::{
    error::AppError,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider, RuntimeSigningKey},
    observability::{BusinessEvent, EventValue, event_sink},
    openid_connect::{
        provider::{SigningAlgorithmDetector, key_signing_algorithms},
        settings::OpenIdConnectSettings,
    },
    pseudonym::Pseudonymizer,
    secret::SecretSealer,
    setting::{Setting, runtime::RefreshableSetting},
};
use identity_domain::{
    key::{
        DataProtectionKeyRing, JwkAlgorithm, KeyData, KeyOid, KeyRepository, KeyUse,
        KeyWithMaterial,
    },
    pseudonym::PseudonymKeyRing,
    secret::{SecretError, SecretRef, Stored},
};
use sea_orm::DatabaseConnection;

use crate::{
    crypto::signing_algorithm::SigningAlgorithmDetectorImpl,
    database::repository::key::PgKeyRepository, observability::pii,
    settings::cache::ReloadableCache,
};

pub struct CachedRuntimeKeyRingProvider {
    key_repo: Arc<dyn KeyRepository>,
    signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    oidc_settings: Setting<OpenIdConnectSettings>,
    sealer: Arc<SecretSealer>,
    cache: ReloadableCache<RuntimeKeyRing>,
}

/// How a load treats a key whose secret cannot be opened.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unopenable {
    /// At startup: the instance must not serve without every key it stores.
    Fail,
    /// On refresh: leave the key out, report it and keep serving the rest.
    Exclude,
}

impl CachedRuntimeKeyRingProvider {
    /// Loads and opens every usable key. Fails when a key cannot be opened,
    /// so an instance without the key encryption keys its data needs never
    /// becomes ready.
    pub async fn new(
        db: DatabaseConnection,
        oidc_settings: Setting<OpenIdConnectSettings>,
        sealer: Arc<SecretSealer>,
    ) -> Result<Self, AppError> {
        let provider = Self::from_repository(
            Arc::new(PgKeyRepository::new(db)),
            Arc::new(SigningAlgorithmDetectorImpl),
            oidc_settings,
            sealer,
        );
        provider.reload(Unopenable::Fail).await?;
        Ok(provider)
    }

    fn from_repository(
        key_repo: Arc<dyn KeyRepository>,
        signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
        oidc_settings: Setting<OpenIdConnectSettings>,
        sealer: Arc<SecretSealer>,
    ) -> Self {
        Self {
            key_repo,
            signing_algorithm_detector,
            oidc_settings,
            sealer,
            cache: ReloadableCache::new(RuntimeKeyRing::new(
                DataProtectionKeyRing::new(vec![]),
                None,
            )),
        }
    }

    /// Opens `keys`, reusing what the current ring opened from the same
    /// stored secret. Returns the opened keys and the secret each came from.
    fn open_all(
        &self,
        current: &RuntimeKeyRing,
        keys: Vec<Stored<KeyWithMaterial>>,
        unopenable: Unopenable,
        opened_from: &mut HashMap<KeyOid, SecretRef>,
    ) -> Result<Vec<KeyWithMaterial>, AppError> {
        let mut opened = Vec::with_capacity(keys.len());
        for key in keys {
            let oid = key.descriptor.oid;
            let reference = key.data.secret().reference;
            let result = match current.opened(oid, reference) {
                Some(reused) => Ok(KeyWithMaterial {
                    descriptor: key.descriptor,
                    data: reused.data.clone(),
                }),
                None => self.sealer.open_record(key.descriptor.oid.as_uuid(), key),
            };
            match result {
                Ok(key) => {
                    opened_from.insert(oid, reference);
                    opened.push(key);
                }
                Err(error) => {
                    report_unopenable(oid, error);
                    if unopenable == Unopenable::Fail {
                        return Err(AppError::internal_at("key.ring.open", error));
                    }
                }
            }
        }
        Ok(opened)
    }

    async fn load(&self, unopenable: Unopenable) -> Result<RuntimeKeyRing, AppError> {
        let current = self.cache.current();
        let mut opened_from = HashMap::new();
        let symmetric_keys = self.open_all(
            &current,
            self.key_repo.list_unrevoked_symmetric().await?,
            unopenable,
            &mut opened_from,
        )?;
        let asymmetric_keys = self.open_all(
            &current,
            self.key_repo.list_active_asymmetric().await?,
            unopenable,
            &mut opened_from,
        )?;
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

            let mut candidates = Vec::new();
            for (index, key) in asymmetric_keys.iter().enumerate() {
                let KeyData::Asymmetric(data) = &key.data else {
                    continue;
                };
                // A key signs only with the algorithms it publishes a binding for.
                for algorithm in
                    key_signing_algorithms(self.signing_algorithm_detector.as_ref(), key)
                {
                    if let Some(binding) =
                        bindings.get(&(key.descriptor.oid, JwkAlgorithm::from(algorithm)))
                    {
                        candidates.push((
                            index,
                            identity_domain::protocol::identifier::key_id(binding.oid),
                            data.private_key.clone(),
                            algorithm,
                        ));
                    }
                }
            }
            let preferred = self.oidc_settings.current().default_signing_algorithm;
            let selected = if let Some(preferred_alg) = preferred {
                if let Some(matched) = candidates
                    .iter()
                    .find(|(_, _, _, algorithm)| *algorithm == preferred_alg)
                {
                    Some(matched)
                } else {
                    if !candidates.is_empty() {
                        tracing::warn!(
                            algorithm = %preferred_alg,
                            "configured default signing algorithm has no active signing key; falling back to recommended algorithm"
                        );
                    }
                    candidates.iter().min_by_key(|(index, _, _, algorithm)| {
                        (algorithm.recommended_rank(), *index)
                    })
                }
            } else {
                candidates
                    .iter()
                    .min_by_key(|(index, _, _, algorithm)| (algorithm.recommended_rank(), *index))
            };

            if let Some((_, key_id, private_key_pem, algorithm)) = selected {
                signing_key = Some(RuntimeSigningKey {
                    key_id: key_id.clone(),
                    private_key_pem: private_key_pem.clone(),
                    algorithm: *algorithm,
                });
            }
        }

        let (pseudonymization_keys, data_protection_keys) = symmetric_keys
            .into_iter()
            .partition(|key| key.descriptor.key_use == KeyUse::Pseudonymization);
        Ok(RuntimeKeyRing::new(
            DataProtectionKeyRing::new(data_protection_keys),
            signing_key,
        )
        .with_pseudonymization(PseudonymKeyRing::new(pseudonymization_keys))
        .with_asymmetric_keys(asymmetric_keys)
        .with_opened_from(opened_from))
    }

    #[tracing::instrument(skip_all, name = "key.ring.refresh")]
    async fn refresh(&self) -> Result<(), AppError> {
        self.reload(Unopenable::Exclude).await
    }

    async fn reload(&self, unopenable: Unopenable) -> Result<(), AppError> {
        let change = self.cache.refresh_with(|| self.load(unopenable)).await?;
        // Telemetry has no access to the ring, so it is handed the current key.
        pii::install(
            self.cache
                .current()
                .pseudonymization()
                .current()
                .and_then(Pseudonymizer::from_key),
        );
        if let Some((previous, next)) = change {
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

/// A stored key the ring could not open. Only its OID and the reason are
/// reported, never anything of the key.
fn report_unopenable(oid: KeyOid, error: SecretError) {
    tracing::error!(
        key_oid = %oid.as_uuid(),
        reason = %error,
        "stored key cannot be opened"
    );
    event_sink().emit(
        BusinessEvent::business("key.ring.open")
            .outcome("failure")
            .reason(error.reason())
            .attribute("key_oid", EventValue::Text(oid.as_uuid().to_string())),
    );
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
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use arc_swap::ArcSwap;
    use async_trait::async_trait;
    use identity_application::key::symmetric::generate_symmetric_key;
    use identity_application::{
        key::runtime::RuntimeKeyRingProvider, openid_connect::provider::SigningAlgorithmDetector,
        secret::SecretSealer,
    };
    use identity_domain::{
        key::{
            AsymmetricKeyData, CreateKeyJwkInput, CreateKeyTransaction, JwaSigningAlgorithm,
            JwkAlgorithm, KeyData, KeyDescriptor, KeyFilter, KeyJwk, KeyJwkOid, KeyOid,
            KeyPageData, KeyQuery, KeyRepository, KeyRepositoryError, KeyRotationResult, KeyType,
            KeyUse, KeyWithMaterial, PublicJwk, RevokeKeyTransaction, RotateKeyTransaction,
            RotationMaterial, SetDefaultSigningAlgorithmTransaction, SymmetricKeyAlgorithm,
            SymmetricKeyData,
        },
        secret::{HeldSecret, HoldsSecret, Sealed, SecretRef, Stored},
    };
    use jiff::{SignedDuration, Timestamp};
    use uuid::Uuid;

    use super::{CachedRuntimeKeyRingProvider, Unopenable};
    use crate::secret::ephemeral_secret_sealer;

    struct StubKeyRepository {
        symmetric: Mutex<Vec<Stored<KeyWithMaterial>>>,
        asymmetric: Mutex<Vec<Stored<KeyWithMaterial>>>,
        active: Mutex<Vec<KeyJwk>>,
        list_calls: AtomicUsize,
    }

    impl StubKeyRepository {
        fn new(
            symmetric: Vec<Stored<KeyWithMaterial>>,
            asymmetric: Vec<Stored<KeyWithMaterial>>,
            active: Vec<KeyJwk>,
        ) -> Self {
            Self {
                symmetric: Mutex::new(symmetric),
                asymmetric: Mutex::new(asymmetric),
                active: Mutex::new(active),
                list_calls: AtomicUsize::new(0),
            }
        }
    }

    /// `key` as the store holds it: its secret sealed by `sealer`.
    fn stored(sealer: &SecretSealer, key: &KeyWithMaterial) -> Stored<KeyWithMaterial> {
        let sealed: Sealed<KeyData> = sealer
            .seal_record(key.descriptor.oid.as_uuid(), key.data.clone())
            .unwrap();
        KeyWithMaterial {
            descriptor: key.descriptor.clone(),
            data: sealed
                .try_map_secrets(|_, secret| {
                    Ok::<_, std::convert::Infallible>(HeldSecret::from(secret))
                })
                .unwrap_or_else(|never| match never {}),
        }
    }

    /// `key` with its secret reference kept and its sealed secret gone.
    fn without_secret(key: &Stored<KeyWithMaterial>) -> Stored<KeyWithMaterial> {
        let reference = key.data.secret().reference;
        key.clone()
            .try_map_secrets(|_, _| {
                Ok::<_, std::convert::Infallible>(HeldSecret::new(reference, None))
            })
            .unwrap_or_else(|never| match never {})
    }

    fn settings(
        algorithm: Option<JwaSigningAlgorithm>,
    ) -> identity_application::setting::Setting<
        identity_application::openid_connect::settings::OpenIdConnectSettings,
    > {
        identity_application::setting::Setting::fixed(
            identity_application::openid_connect::settings::OpenIdConnectSettings {
                default_signing_algorithm: algorithm,
                ..Default::default()
            },
        )
    }

    #[async_trait]
    impl KeyRepository for StubKeyRepository {
        async fn find_by_oid(
            &self,
            _oid: KeyOid,
        ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
            Ok(None)
        }

        async fn list_active_asymmetric(
            &self,
        ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
            Ok(self.asymmetric.lock().unwrap().clone())
        }

        async fn list_unrevoked_symmetric(
            &self,
        ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
            Ok(self.symmetric.lock().unwrap().clone())
        }

        async fn create(
            &self,
            _oid: KeyOid,
            _data: &Sealed<KeyData>,
            _expires_at: Option<Timestamp>,
        ) -> Result<Stored<KeyWithMaterial>, KeyRepositoryError> {
            unreachable!()
        }

        async fn create_symmetric_if_absent(
            &self,
            _oid: KeyOid,
            _data: &Sealed<KeyData>,
            _now: Timestamp,
        ) -> Result<bool, KeyRepositoryError> {
            unreachable!()
        }

        async fn update_certificate_by_oid(
            &self,
            _oid: KeyOid,
            _certificate_pem: &str,
        ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
            unreachable!()
        }

        async fn revoke_by_oid(
            &self,
            _oid: KeyOid,
            _revoked_at: Timestamp,
        ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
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

        async fn set_default_signing_algorithm(
            &self,
            _transaction: SetDefaultSigningAlgorithmTransaction,
        ) -> Result<JwaSigningAlgorithm, KeyRepositoryError> {
            unreachable!()
        }

        async fn list_due_for_rotation(
            &self,
            _now: Timestamp,
        ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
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
        fn detect(&self, _public_key_pem: &str) -> Vec<JwaSigningAlgorithm> {
            vec![JwaSigningAlgorithm::Rs256, JwaSigningAlgorithm::Ps256]
        }
    }

    fn asymmetric_key(created_at: Timestamp) -> KeyWithMaterial {
        labelled_asymmetric_key(created_at, "pub")
    }

    /// An asymmetric key whose public key is `label`, which detectors here
    /// read in place of a real key.
    fn labelled_asymmetric_key(created_at: Timestamp, label: &str) -> KeyWithMaterial {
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
                public_key: label.to_owned(),
                private_key: format!("private of {label}"),
                certificate: None,
            }),
        }
    }

    fn symmetric_key(created_at: Timestamp) -> KeyWithMaterial {
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Symmetric,
                key_use: KeyUse::DataProtection,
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

    #[tokio::test]
    async fn pseudonymization_keys_never_protect_data_and_the_newest_one_is_current() {
        let now = Timestamp::now();
        let sealer = ephemeral_secret_sealer().unwrap();
        let protection = symmetric_key(now - SignedDuration::from_mins(5));
        let pseudonymization = |created_at, expires_at| {
            let mut key = symmetric_key(created_at);
            key.descriptor.key_use = KeyUse::Pseudonymization;
            key.descriptor.expires_at = Some(expires_at);
            key.data = generate_symmetric_key(SymmetricKeyAlgorithm::HmacSha256);
            key
        };
        let expired = pseudonymization(now - SignedDuration::from_hours(72), now);
        let current = pseudonymization(now, now + SignedDuration::from_hours(24));
        let provider = CachedRuntimeKeyRingProvider::from_repository(
            Arc::new(StubKeyRepository::new(
                [&expired, &protection, &current]
                    .map(|key| stored(&sealer, key))
                    .to_vec(),
                vec![],
                vec![],
            )),
            Arc::new(StubDetector),
            settings(None),
            sealer,
        );

        let ring = provider.load(Unopenable::Fail).await.unwrap();

        assert_eq!(ring.data_protection().keys(), [protection]);
        // An expired key can still generate its historical pseudonyms.
        assert_eq!(ring.pseudonymization().keys(), [current.clone(), expired]);
        assert_eq!(ring.pseudonymization().current(), Some(&current));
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
                kid: Some(identity_domain::protocol::identifier::key_id(oid)),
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

        let sealer = ephemeral_secret_sealer().unwrap();
        let key_repo = Arc::new(StubKeyRepository::new(
            vec![stored(&sealer, &symmetric_key(now))],
            vec![stored(&sealer, &first_asym), stored(&sealer, &second_asym)],
            vec![first_binding.clone(), second_binding.clone()],
        ));

        let provider = CachedRuntimeKeyRingProvider::from_repository(
            key_repo.clone(),
            Arc::new(StubDetector),
            settings(Some(JwaSigningAlgorithm::Rs256)),
            sealer,
        );
        provider.refresh().await.unwrap();
        let first_ring = provider.current_value();
        assert_eq!(key_repo.list_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            first_ring.signing_key().map(|k| k.key_id.as_str()),
            Some(
                identity_domain::protocol::identifier::key_id(first_binding.oid.as_uuid()).as_str()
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
                identity_domain::protocol::identifier::key_id(second_binding.oid.as_uuid())
                    .as_str()
            )
        );
    }

    #[tokio::test]
    async fn configured_default_algorithm_is_preserved_over_newer_keys_and_switches_on_update() {
        let now = Timestamp::now();
        let es256_newer = labelled_asymmetric_key(now, "es256");
        let mldsa_older = labelled_asymmetric_key(now - SignedDuration::from_mins(5), "ml-dsa-65");
        let es256_binding = jwk_binding(es256_newer.descriptor.oid, JwaSigningAlgorithm::Es256);
        let mldsa_binding = jwk_binding(mldsa_older.descriptor.oid, JwaSigningAlgorithm::MlDsa65);

        struct PerKeyDetector(HashMap<&'static str, Vec<JwaSigningAlgorithm>>);
        impl SigningAlgorithmDetector for PerKeyDetector {
            fn detect(&self, public_key_pem: &str) -> Vec<JwaSigningAlgorithm> {
                self.0.get(public_key_pem).cloned().unwrap_or_default()
            }
        }

        let detector = Arc::new(PerKeyDetector(HashMap::from([
            ("es256", vec![JwaSigningAlgorithm::Es256]),
            ("ml-dsa-65", vec![JwaSigningAlgorithm::MlDsa65]),
        ])));
        let sealer = ephemeral_secret_sealer().unwrap();
        let key_repo = Arc::new(StubKeyRepository::new(
            vec![stored(&sealer, &symmetric_key(now))],
            vec![stored(&sealer, &es256_newer), stored(&sealer, &mldsa_older)],
            vec![es256_binding.clone(), mldsa_binding.clone()],
        ));
        let slot = Arc::new(ArcSwap::from_pointee(
            identity_application::openid_connect::settings::OpenIdConnectSettings {
                default_signing_algorithm: Some(JwaSigningAlgorithm::MlDsa65),
                ..Default::default()
            },
        ));
        let oidc_settings = identity_application::setting::Setting::from_shared(Arc::clone(&slot));

        let provider = CachedRuntimeKeyRingProvider::from_repository(
            key_repo.clone(),
            detector.clone(),
            oidc_settings,
            sealer,
        );
        provider.refresh().await.unwrap();
        assert_eq!(
            provider.current_value().signing_key().map(|k| k.algorithm),
            Some(JwaSigningAlgorithm::MlDsa65)
        );

        // Switching default_signing_algorithm and refreshing selects ES256.
        slot.store(Arc::new(
            identity_application::openid_connect::settings::OpenIdConnectSettings {
                default_signing_algorithm: Some(JwaSigningAlgorithm::Es256),
                ..Default::default()
            },
        ));
        provider.refresh().await.unwrap();
        assert_eq!(
            provider.current_value().signing_key().map(|k| k.algorithm),
            Some(JwaSigningAlgorithm::Es256)
        );

        // When unset (None), fallback picks recommended ML-DSA-65 over newer ES256.
        slot.store(Arc::new(
            identity_application::openid_connect::settings::OpenIdConnectSettings {
                default_signing_algorithm: None,
                ..Default::default()
            },
        ));
        provider.refresh().await.unwrap();
        assert_eq!(
            provider.current_value().signing_key().map(|k| k.algorithm),
            Some(JwaSigningAlgorithm::MlDsa65)
        );
    }

    #[tokio::test]
    async fn the_ring_holds_the_opened_keys_and_reuses_them_while_their_secret_is_unchanged() {
        let now = Timestamp::now();
        let signing = asymmetric_key(now);
        let protection = symmetric_key(now);
        let binding = jwk_binding(signing.descriptor.oid, JwaSigningAlgorithm::Rs256);
        let sealer = ephemeral_secret_sealer().unwrap();
        let stored_signing = stored(&sealer, &signing);
        let stored_protection = stored(&sealer, &protection);
        let key_repo = Arc::new(StubKeyRepository::new(
            vec![stored_protection.clone()],
            vec![stored_signing.clone()],
            vec![binding],
        ));
        let provider = CachedRuntimeKeyRingProvider::from_repository(
            key_repo.clone(),
            Arc::new(StubDetector),
            settings(Some(JwaSigningAlgorithm::Rs256)),
            sealer,
        );
        provider.reload(Unopenable::Fail).await.unwrap();
        let ring = provider.current_value();
        assert_eq!(ring.asymmetric_keys(), std::slice::from_ref(&signing));
        assert_eq!(
            ring.signing_key().map(|key| key.private_key_pem.as_str()),
            Some("private of pub")
        );
        assert_eq!(ring.data_protection().keys().len(), 1);

        // The same secret is not opened again: with its sealed form gone,
        // the ring still holds what it opened before.
        *key_repo.asymmetric.lock().unwrap() = vec![without_secret(&stored_signing)];
        *key_repo.symmetric.lock().unwrap() = vec![without_secret(&stored_protection)];
        provider.refresh().await.unwrap();
        assert!(Arc::ptr_eq(&ring, &provider.current_value()));
    }

    #[tokio::test]
    async fn startup_fails_when_a_stored_key_cannot_be_opened() {
        let now = Timestamp::now();
        let sealer = ephemeral_secret_sealer().unwrap();
        let other_sealer = ephemeral_secret_sealer().unwrap();
        let signing = asymmetric_key(now);
        let key_repo = Arc::new(StubKeyRepository::new(
            vec![],
            vec![stored(&other_sealer, &signing)],
            vec![jwk_binding(
                signing.descriptor.oid,
                JwaSigningAlgorithm::Rs256,
            )],
        ));
        let provider = CachedRuntimeKeyRingProvider::from_repository(
            key_repo,
            Arc::new(StubDetector),
            settings(Some(JwaSigningAlgorithm::Rs256)),
            sealer,
        );

        assert!(provider.reload(Unopenable::Fail).await.is_err());
    }

    #[tokio::test]
    async fn refresh_leaves_out_a_key_it_cannot_open_and_keeps_the_rest() {
        let now = Timestamp::now();
        let sealer = ephemeral_secret_sealer().unwrap();
        let kept = asymmetric_key(now);
        let replaced = asymmetric_key(now - SignedDuration::from_mins(5));
        let kept_binding = jwk_binding(kept.descriptor.oid, JwaSigningAlgorithm::Rs256);
        let replaced_binding = jwk_binding(replaced.descriptor.oid, JwaSigningAlgorithm::Rs256);
        let stored_kept = stored(&sealer, &kept);
        let key_repo = Arc::new(StubKeyRepository::new(
            vec![],
            vec![stored_kept.clone(), stored(&sealer, &replaced)],
            vec![kept_binding, replaced_binding],
        ));
        let provider = CachedRuntimeKeyRingProvider::from_repository(
            key_repo.clone(),
            Arc::new(StubDetector),
            settings(Some(JwaSigningAlgorithm::Rs256)),
            Arc::clone(&sealer),
        );
        provider.reload(Unopenable::Fail).await.unwrap();
        assert_eq!(provider.current_value().asymmetric_keys().len(), 2);

        // The second key now refers to a secret that is not there.
        let mut unopenable = stored(&sealer, &replaced);
        unopenable.data = unopenable
            .data
            .map_secret_ref(|_| HeldSecret::new(SecretRef::generate(), None));
        *key_repo.asymmetric.lock().unwrap() = vec![stored_kept, unopenable];
        provider.refresh().await.unwrap();

        assert_eq!(
            provider.current_value().asymmetric_keys(),
            std::slice::from_ref(&kept)
        );
    }
}
