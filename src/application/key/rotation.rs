use std::sync::Arc;

use identity_domain::key::{
    GeneratedKeyJwk, KeyData, KeyOid, KeyRepository, KeyWithMaterial, SymmetricKeyAlgorithm,
};
pub use identity_domain::key::{KEY_LIFETIME, KEY_ROTATION_AGE, RotationMaterial};
use identity_domain::secret::Stored;
use jiff::Timestamp;
use tracing::{error, info};

use crate::{
    error::AppError,
    key::{runtime::RuntimeKeyRingProvider, symmetric::generate_symmetric_key},
    secret::SecretSealer,
};

/// A successor's material before it is sealed.
pub struct GeneratedKeyMaterial {
    pub data: KeyData,
    pub jwks: Vec<GeneratedKeyJwk>,
}

/// Generates a key's successor from its public parts alone: the predecessor
/// stays sealed. A successor of a signing key publishes the algorithms the
/// predecessor publishes, as `previous.descriptor.algorithms` lists them.
pub trait KeyRotationMaterialGenerator: Send + Sync {
    fn generate(
        &self,
        previous: &Stored<KeyWithMaterial>,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Result<GeneratedKeyMaterial, AppError>;
}

/// Generates and seals the successor of `previous` under a new OID.
pub fn successor_material(
    generator: &dyn KeyRotationMaterialGenerator,
    sealer: &SecretSealer,
    previous: &Stored<KeyWithMaterial>,
    now: Timestamp,
) -> Result<RotationMaterial, AppError> {
    let generated = generator.generate(previous, now, now + KEY_LIFETIME)?;
    let oid = KeyOid::generate();
    Ok(RotationMaterial {
        oid,
        data: sealer
            .seal_record(oid.as_uuid(), generated.data)
            .map_err(AppError::internal)?,
        jwks: generated.jwks,
    })
}

pub struct KeyRotationService {
    repository: Arc<dyn KeyRepository>,
    generator: Arc<dyn KeyRotationMaterialGenerator>,
    sealer: Arc<SecretSealer>,
    runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
}

impl KeyRotationService {
    pub fn new(
        repository: Arc<dyn KeyRepository>,
        generator: Arc<dyn KeyRotationMaterialGenerator>,
        sealer: Arc<SecretSealer>,
        runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    ) -> Self {
        Self {
            repository,
            generator,
            sealer,
            runtime_key_ring,
        }
    }

    /// Makes the first pseudonymization key when there is none. Identity
    /// creates and replaces these keys by itself; none is ever configured.
    pub async fn ensure_pseudonymization_key(&self) -> Result<bool, AppError> {
        let current = self.runtime_key_ring.current_value();
        if current.pseudonymization().current().is_some() {
            return Ok(false);
        }
        let oid = KeyOid::generate();
        let data = self
            .sealer
            .seal_record(
                oid.as_uuid(),
                generate_symmetric_key(SymmetricKeyAlgorithm::HmacSha256),
            )
            .map_err(AppError::internal)?;
        let created = self
            .repository
            .create_symmetric_if_absent(oid, &data, Timestamp::now())
            .await?;
        if created {
            info!(key_oid = %oid.as_uuid(), "pseudonymization key created");
        }
        // Another instance may have created it meanwhile.
        self.runtime_key_ring.refresh_value().await?;
        Ok(created)
    }

    pub async fn maintain(&self) -> Result<u64, AppError> {
        let now = Timestamp::now();
        let mut rotated = 0;
        let mut first_error = self.ensure_pseudonymization_key().await.err();
        for previous in self.repository.list_due_for_rotation(now).await? {
            let previous_oid = previous.descriptor.oid;
            let result =
                match successor_material(self.generator.as_ref(), &self.sealer, &previous, now) {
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
