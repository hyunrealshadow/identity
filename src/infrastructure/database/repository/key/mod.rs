mod codec;
mod management;
mod material;
mod rotation;

use async_trait::async_trait;
use identity_domain::key::{
    CreateKeyJwkInput, CreateKeyTransaction, JwaSigningAlgorithm, KeyData, KeyDescriptor,
    KeyFilter, KeyJwk, KeyOid, KeyPageData, KeyQuery, KeyRepository, KeyRepositoryError,
    KeyRotationResult, KeyWithMaterial, RevokeKeyTransaction, RotateKeyTransaction,
    RotationMaterial, SetDefaultSigningAlgorithmTransaction,
};
use identity_domain::secret::{Sealed, Stored};
use jiff::Timestamp;
pub(crate) use material::insert_sealed_key;
pub(crate) use rotation::insert_key;
use sea_orm::DatabaseConnection;

pub struct PgKeyRepository {
    db: DatabaseConnection,
}

impl PgKeyRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl KeyRepository for PgKeyRepository {
    async fn find_by_oid(
        &self,
        oid: KeyOid,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.find_by_oid_impl(oid).await
    }

    async fn list_active_asymmetric(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.list_active_asymmetric_impl().await
    }

    async fn list_unrevoked_symmetric(
        &self,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.list_unrevoked_symmetric_impl().await
    }

    async fn create(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        expires_at: Option<Timestamp>,
    ) -> Result<Stored<KeyWithMaterial>, KeyRepositoryError> {
        self.create_impl(oid, data, expires_at).await
    }

    async fn create_symmetric_if_absent(
        &self,
        oid: KeyOid,
        data: &Sealed<KeyData>,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError> {
        self.create_symmetric_if_absent_impl(oid, data, now).await
    }

    async fn update_certificate_by_oid(
        &self,
        oid: KeyOid,
        certificate_pem: &str,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.update_certificate_by_oid_impl(oid, certificate_pem)
            .await
    }

    async fn revoke_by_oid(
        &self,
        oid: KeyOid,
        revoked_at: Timestamp,
    ) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.revoke_by_oid_impl(oid, revoked_at).await
    }

    async fn create_jwk_batch(
        &self,
        inputs: Vec<CreateKeyJwkInput>,
    ) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
        self.create_jwk_batch_impl(inputs).await
    }

    async fn list_active_jwks(&self) -> Result<Vec<KeyJwk>, KeyRepositoryError> {
        self.list_active_jwks_impl().await
    }

    async fn find_active_jwk_by_key_oid_and_algorithm(
        &self,
        key_oid: KeyOid,
        algorithm: JwaSigningAlgorithm,
    ) -> Result<Option<KeyJwk>, KeyRepositoryError> {
        self.find_active_jwk_by_key_oid_and_algorithm_impl(key_oid, algorithm)
            .await
    }

    async fn delete_jwks_by_key_oid(&self, key_oid: KeyOid) -> Result<(), KeyRepositoryError> {
        self.delete_jwks_by_key_oid_impl(key_oid).await
    }

    async fn count(&self, filter: KeyFilter, now: Timestamp) -> Result<u64, KeyRepositoryError> {
        self.count_impl(filter, now).await
    }

    async fn list(&self, query: KeyQuery) -> Result<KeyPageData, KeyRepositoryError> {
        self.list_impl(query).await
    }

    async fn find(&self, oid: KeyOid) -> Result<Option<KeyDescriptor>, KeyRepositoryError> {
        self.find_impl(oid).await
    }

    async fn create_managed(
        &self,
        transaction: CreateKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError> {
        self.create_managed_impl(transaction).await
    }

    async fn rotate(
        &self,
        transaction: RotateKeyTransaction,
    ) -> Result<KeyRotationResult, KeyRepositoryError> {
        self.rotate_impl(transaction).await
    }

    async fn revoke_managed(
        &self,
        transaction: RevokeKeyTransaction,
    ) -> Result<KeyDescriptor, KeyRepositoryError> {
        self.revoke_managed_impl(transaction).await
    }

    async fn set_default_signing_algorithm(
        &self,
        transaction: SetDefaultSigningAlgorithmTransaction,
    ) -> Result<JwaSigningAlgorithm, KeyRepositoryError> {
        self.set_default_signing_algorithm_impl(transaction).await
    }

    async fn list_due_for_rotation(
        &self,
        now: Timestamp,
    ) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError> {
        self.list_due_for_rotation_impl(now).await
    }

    async fn rotate_if_due(
        &self,
        previous_oid: KeyOid,
        material: RotationMaterial,
        now: Timestamp,
    ) -> Result<bool, KeyRepositoryError> {
        self.rotate_if_due_impl(previous_oid, material, now).await
    }
}
