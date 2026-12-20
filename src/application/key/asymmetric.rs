use std::{collections::HashSet, sync::Arc};

pub use identity_domain::key::GeneratedKeyJwk;
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, CreateKeyJwkInput, JwaEncryptionAlgorithm,
    JwaSigningAlgorithm, JwkAlgorithm, KEY_LIFETIME, KeyData, KeyJwk, KeyOid, KeyRepository,
    KeyWithMaterial,
    generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
};
use identity_domain::secret::Stored;
use jiff::Timestamp;

use crate::{
    application::error::{AppError, codes::key},
    key::runtime::RuntimeKeyRingProvider,
    secret::SecretSealer,
};

/// Builds a key's public JWK bindings. They carry no `kid`: the repository
/// gives each binding its own when it stores it.
pub trait KeyJwkGenerator: Send + Sync {
    fn generate(
        &self,
        private_key_pem: &str,
        certificate_pem: Option<&str>,
    ) -> Result<Vec<GeneratedKeyJwk>, AppError>;

    /// Bindings for a key that signs with `signing` only.
    fn generate_for(
        &self,
        private_key_pem: &str,
        certificate_pem: Option<&str>,
        signing: &[JwaSigningAlgorithm],
    ) -> Result<Vec<GeneratedKeyJwk>, AppError>;

    /// The one binding of a request encryption key: it decrypts `encryption`
    /// only, so no key serves two JWE algorithms (or two HPKE modes).
    fn generate_for_encryption(
        &self,
        private_key_pem: &str,
        encryption: JwaEncryptionAlgorithm,
    ) -> Result<GeneratedKeyJwk, AppError>;
}

/// Issues the certificate a signing key is published with (`x5c`, `x5t`,
/// `x5t#S256`).
pub trait CertificateGenerator: Send + Sync {
    fn generate_self_signed(
        &self,
        private_key_pem: &str,
        domain: &str,
        algorithm: &AsymmetricKeyAlgorithm,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Result<String, AppError>;
}

#[derive(Debug, Clone)]
pub struct GenerateAsymmetricKeyInput {
    pub algorithm: AsymmetricKeyAlgorithm,
    pub certificate: Option<String>,
}

pub struct AsymmetricKeyService {
    repo: Arc<dyn KeyRepository>,
    generator: Arc<dyn AsymmetricKeyGenerator>,
    jwk_generator: Arc<dyn KeyJwkGenerator>,
    runtime_key_ring: Option<Arc<dyn RuntimeKeyRingProvider>>,
}

impl AsymmetricKeyService {
    #[must_use]
    pub fn new(
        repo: Arc<dyn KeyRepository>,
        generator: Arc<dyn AsymmetricKeyGenerator>,
        jwk_generator: Arc<dyn KeyJwkGenerator>,
    ) -> Self {
        Self {
            repo,
            generator,
            jwk_generator,
            runtime_key_ring: None,
        }
    }

    #[must_use]
    pub fn with_runtime_key_ring(
        mut self,
        runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    ) -> Self {
        self.runtime_key_ring = Some(runtime_key_ring);
        self
    }

    async fn refresh_runtime_key_ring(&self) -> Result<(), AppError> {
        if let Some(provider) = &self.runtime_key_ring {
            provider.refresh_value().await?;
        }
        Ok(())
    }

    /// Every usable asymmetric key, opened by the runtime key ring; none
    /// without one.
    #[must_use]
    pub fn opened_keys(&self) -> Vec<KeyWithMaterial> {
        self.runtime_key_ring
            .as_ref()
            .map(|provider| provider.current_value().asymmetric_keys().to_vec())
            .unwrap_or_default()
    }

    pub async fn list_available_jwks(&self) -> Result<Vec<KeyJwk>, AppError> {
        let mut jwks = self.repo.list_active_jwks().await?;
        if let Some(key_id) = self.runtime_key_ring.as_ref().and_then(|provider| {
            provider
                .current_value()
                .signing_key()
                .map(|key| key.key_id.clone())
        }) {
            prioritize_current_signing_key(&mut jwks, &key_id);
        }
        Ok(jwks)
    }

    /// The key set clients see. A retired signing key stays in it so its
    /// signatures verify; a retired request encryption key leaves it, so new
    /// requests use its successor while cached copies still decrypt.
    pub async fn list_published_jwks(&self) -> Result<Vec<KeyJwk>, AppError> {
        let retired = self
            .repo
            .list_active_asymmetric()
            .await?
            .into_iter()
            .filter(|key| key.descriptor.rotated_at.is_some())
            .map(|key| key.descriptor.oid)
            .collect::<HashSet<_>>();
        let mut jwks = self.list_available_jwks().await?;
        jwks.retain(|binding| {
            matches!(binding.algorithm, JwkAlgorithm::Signing(_))
                || !retired.contains(&binding.key_oid)
        });
        Ok(jwks)
    }

    pub async fn find_active_signing_key_by_kid(
        &self,
        kid: &str,
        alg: JwaSigningAlgorithm,
    ) -> Result<Option<Stored<KeyWithMaterial>>, AppError> {
        let bindings = self.list_available_jwks().await?;
        let Some(binding) = crate::openid_connect::find_signing_binding_by_kid(&bindings, kid, alg)
        else {
            return Ok(None);
        };
        Ok(self.repo.find_by_oid(binding.key_oid).await?)
    }

    /// Generates a key, publishes its JWKs and stores it sealed with
    /// `sealer`.
    pub async fn generate_and_store(
        &self,
        sealer: &SecretSealer,
        input: GenerateAsymmetricKeyInput,
    ) -> Result<Stored<KeyWithMaterial>, AppError> {
        let spec = AsymmetricKeySpec {
            algorithm: input.algorithm,
            signing: None,
        };

        let mut data = self.generator.generate(&spec)?;

        if let Some(certificate) = input.certificate {
            validate_certificate_pem(&certificate)?;
            data.certificate = Some(certificate);
        }

        let oid = KeyOid::generate();
        let jwk_inputs = build_jwk_inputs(oid, &data, self.jwk_generator.as_ref())?;
        let sealed = sealer
            .seal_record(oid.as_uuid(), KeyData::Asymmetric(data))
            .map_err(AppError::internal)?;
        let expires_at = Some(Timestamp::now() + KEY_LIFETIME);
        let key = self.repo.create(oid, &sealed, expires_at).await?;
        if !jwk_inputs.is_empty() {
            self.repo.create_jwk_batch(jwk_inputs).await?;
        }

        self.refresh_runtime_key_ring().await?;
        Ok(key)
    }

    pub async fn revoke(&self, oid: KeyOid) -> Result<Stored<KeyWithMaterial>, AppError> {
        let key = self
            .repo
            .revoke_by_oid(oid, Timestamp::now())
            .await?
            .ok_or(key::error::NotFound)?;
        self.refresh_runtime_key_ring().await?;
        Ok(key)
    }
}

fn prioritize_current_signing_key(jwks: &mut [KeyJwk], key_id: &str) {
    if let Some(position) = jwks
        .iter()
        .position(|binding| binding.jwk.key_id() == Some(key_id))
    {
        jwks[..=position].rotate_right(1);
    }
}

fn build_jwk_inputs(
    oid: KeyOid,
    data: &AsymmetricKeyData,
    jwk_generator: &dyn KeyJwkGenerator,
) -> Result<Vec<CreateKeyJwkInput>, AppError> {
    let jwks = jwk_generator.generate(&data.private_key, data.certificate.as_deref())?;

    Ok(jwks
        .into_iter()
        .map(|generated| CreateKeyJwkInput {
            key_oid: oid,
            algorithm: generated.algorithm,
            jwk: generated.jwk,
        })
        .collect())
}

fn validate_certificate_pem(certificate_pem: &str) -> Result<(), AppError> {
    let trimmed = certificate_pem.trim();
    if trimmed.starts_with("-----BEGIN CERTIFICATE-----")
        && trimmed.ends_with("-----END CERTIFICATE-----")
    {
        return Ok(());
    }

    Err(key::error::InvalidCertificatePem.into())
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::prioritize_current_signing_key;
    use crate::domain::key::{KeyJwk, KeyJwkOid, KeyOid, PublicJwk};

    #[test]
    fn published_jwks_start_with_the_runtime_signing_key() {
        let binding = |kid: Uuid| KeyJwk {
            oid: KeyJwkOid::from_uuid(kid),
            key_oid: KeyOid::generate(),
            algorithm: "RS256".parse().unwrap(),
            jwk: PublicJwk::Rsa {
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
                kid: Some(kid.to_string()),
                n: "modulus".to_owned(),
                e: "AQAB".to_owned(),
                x5c: None,
                x5t: None,
                x5t_s256: None,
            },
            created_at: Timestamp::now(),
        };
        let previous = Uuid::new_v4();
        let current = Uuid::new_v4();
        let another = Uuid::new_v4();
        let mut jwks = vec![binding(previous), binding(another), binding(current)];

        prioritize_current_signing_key(&mut jwks, &current.to_string());

        let published: Vec<_> = jwks.iter().map(|binding| binding.oid.as_uuid()).collect();
        assert_eq!(published, vec![current, previous, another]);
    }
}
