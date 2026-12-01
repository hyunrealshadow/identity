use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::key::{Key, KeyData, KeyOid};
use jiff::{SignedDuration, Timestamp};
use tracing::{error, info};
use uuid::Uuid;

use super::asymmetric::GeneratedKeyJwk;
use crate::{error::AppError, key::runtime::RuntimeKeyRingProvider};

pub const KEY_LIFETIME: SignedDuration = SignedDuration::from_hours(24 * 90);
pub const KEY_ROTATION_AGE: SignedDuration = SignedDuration::from_hours(24 * 60);

pub struct RotationMaterial {
    pub data: KeyData,
    pub jwks: Vec<GeneratedKeyJwk>,
}

pub trait KeyRotationMaterialGenerator: Send + Sync {
    fn generate(&self, previous: &Key) -> Result<RotationMaterial, AppError>;
}

#[async_trait]
pub trait KeyRotationRepository: Send + Sync {
    async fn list_due(&self, now: Timestamp) -> Result<Vec<Key>, AppError>;

    /// Inserts the successor, its JWK bindings and marks the predecessor in
    /// one transaction. A competing instance returns false after rechecking.
    async fn rotate_if_due(
        &self,
        previous_oid: KeyOid,
        material: RotationMaterial,
        now: Timestamp,
    ) -> Result<bool, AppError>;
}

pub struct KeyRotationService {
    repository: Arc<dyn KeyRotationRepository>,
    generator: Arc<dyn KeyRotationMaterialGenerator>,
    runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
}

impl KeyRotationService {
    pub fn new(
        repository: Arc<dyn KeyRotationRepository>,
        generator: Arc<dyn KeyRotationMaterialGenerator>,
        runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    ) -> Self {
        Self {
            repository,
            generator,
            runtime_key_ring,
        }
    }

    pub async fn maintain(&self) -> Result<u64, AppError> {
        let now = Timestamp::now();
        let mut rotated = 0;
        let mut first_error = None;
        for previous in self.repository.list_due(now).await? {
            let result = match self.generator.generate(&previous) {
                Ok(material) => {
                    self.repository
                        .rotate_if_due(previous.oid, material, now)
                        .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(changed) => {
                    rotated += u64::from(changed);
                    if changed {
                        info!(key_oid = %Uuid::from(previous.oid), "key rotated");
                    }
                }
                Err(error) => {
                    error!(key_oid = %Uuid::from(previous.oid), error = %error, "key rotation failed");
                    first_error.get_or_insert(error);
                }
            }
        }
        if rotated > 0 {
            self.runtime_key_ring.refresh_value().await?;
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(rotated),
        }
    }
}
