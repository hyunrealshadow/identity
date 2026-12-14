use std::sync::Arc;

pub use identity_domain::key::{KEY_LIFETIME, KEY_ROTATION_AGE, RotationMaterial};
use identity_domain::key::{KeyRepository, KeyWithMaterial};
use jiff::Timestamp;
use tracing::{error, info};

use crate::{error::AppError, key::runtime::RuntimeKeyRingProvider};

pub trait KeyRotationMaterialGenerator: Send + Sync {
    fn generate(
        &self,
        previous: &KeyWithMaterial,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Result<RotationMaterial, AppError>;
}

pub struct KeyRotationService {
    repository: Arc<dyn KeyRepository>,
    generator: Arc<dyn KeyRotationMaterialGenerator>,
    runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
}

impl KeyRotationService {
    pub fn new(
        repository: Arc<dyn KeyRepository>,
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
        for previous in self.repository.list_due_for_rotation(now).await? {
            let previous_oid = previous.descriptor.oid;
            let result = match self.generator.generate(&previous, now, now + KEY_LIFETIME) {
                Ok(material) => self
                    .repository
                    .rotate_if_due(previous_oid, material, now)
                    .await
                    .map_err(AppError::from),
                Err(error) => Err(error),
            };
            match result {
                Ok(changed) => {
                    rotated += u64::from(changed);
                    if changed {
                        info!(key_oid = %previous_oid.as_uuid(), "key rotated");
                    }
                }
                Err(error) => {
                    error!(key_oid = %previous_oid.as_uuid(), error = %error, "key rotation failed");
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
