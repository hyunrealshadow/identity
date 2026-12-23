use identity_domain::key::{
    CreateKeyJwkInput, CreateKeyTransaction, JwaSigningAlgorithm, KeyData, KeyDescriptor,
    KeyFilter, KeyJwk, KeyOid, KeyPageData, KeyQuery, KeyRepository, KeyRepositoryError,
    KeyRotationResult, KeyWithMaterial, RevokeKeyTransaction, RotateKeyTransaction,
    RotationMaterial, SetDefaultSigningAlgorithmTransaction,
};
use identity_domain::secret::{Sealed, Stored};
use jiff::Timestamp;
use mockall::mock;

mock! {
    pub KeyRepository {}

    #[async_trait::async_trait]
    impl KeyRepository for KeyRepository {
        async fn find_by_oid(&self, oid: KeyOid) -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn list_active_asymmetric(&self) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn list_unrevoked_symmetric(&self) -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn create(&self, oid: KeyOid, data: &Sealed<KeyData>, expires_at: Option<Timestamp>)
            -> Result<Stored<KeyWithMaterial>, KeyRepositoryError>;
        async fn create_symmetric_if_absent(&self, oid: KeyOid, data: &Sealed<KeyData>, now: Timestamp)
            -> Result<bool, KeyRepositoryError>;
        async fn update_certificate_by_oid(&self, oid: KeyOid, certificate_pem: &str)
            -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn revoke_by_oid(&self, oid: KeyOid, revoked_at: Timestamp)
            -> Result<Option<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn create_jwk_batch(&self, inputs: Vec<CreateKeyJwkInput>)
            -> Result<Vec<KeyJwk>, KeyRepositoryError>;
        async fn list_active_jwks(&self) -> Result<Vec<KeyJwk>, KeyRepositoryError>;
        async fn find_active_jwk_by_key_oid_and_algorithm(
            &self,
            key_oid: KeyOid,
            algorithm: JwaSigningAlgorithm,
        ) -> Result<Option<KeyJwk>, KeyRepositoryError>;
        async fn delete_jwks_by_key_oid(&self, key_oid: KeyOid) -> Result<(), KeyRepositoryError>;
        async fn count(&self, filter: KeyFilter, now: Timestamp) -> Result<u64, KeyRepositoryError>;
        async fn list(&self, query: KeyQuery) -> Result<KeyPageData, KeyRepositoryError>;
        async fn find(&self, oid: KeyOid) -> Result<Option<KeyDescriptor>, KeyRepositoryError>;
        async fn create_managed(&self, transaction: CreateKeyTransaction)
            -> Result<KeyDescriptor, KeyRepositoryError>;
        async fn rotate(&self, transaction: RotateKeyTransaction)
            -> Result<KeyRotationResult, KeyRepositoryError>;
        async fn revoke_managed(&self, transaction: RevokeKeyTransaction)
            -> Result<KeyDescriptor, KeyRepositoryError>;
        async fn set_default_signing_algorithm(&self, transaction: SetDefaultSigningAlgorithmTransaction)
            -> Result<JwaSigningAlgorithm, KeyRepositoryError>;
        async fn list_due_for_rotation(&self, now: Timestamp)
            -> Result<Vec<Stored<KeyWithMaterial>>, KeyRepositoryError>;
        async fn rotate_if_due(
            &self,
            previous_oid: KeyOid,
            material: RotationMaterial,
            now: Timestamp,
        ) -> Result<bool, KeyRepositoryError>;
    }
}
