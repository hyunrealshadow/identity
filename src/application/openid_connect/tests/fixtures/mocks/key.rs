use identity_domain::key::{
    CreateKeyJwkInput, CreateKeyTransaction, JwaSigningAlgorithm, KeyDescriptor, KeyFilter, KeyJwk,
    KeyOid, KeyPageData, KeyQuery, KeyRepository, KeyRepositoryError, KeyRotationResult,
    RevokeKeyTransaction, RotateKeyTransaction, RotationMaterial, SealedKeyData,
    SetDefaultSigningAlgorithmTransaction, StoredKey,
};
use jiff::Timestamp;
use mockall::mock;

mock! {
    pub KeyRepository {}

    #[async_trait::async_trait]
    impl KeyRepository for KeyRepository {
        async fn find_by_oid(&self, oid: KeyOid) -> Result<Option<StoredKey>, KeyRepositoryError>;
        async fn list_active_asymmetric(&self) -> Result<Vec<StoredKey>, KeyRepositoryError>;
        async fn list_decryptable_symmetric(&self) -> Result<Vec<StoredKey>, KeyRepositoryError>;
        async fn create(&self, oid: KeyOid, data: &SealedKeyData, expires_at: Option<Timestamp>)
            -> Result<StoredKey, KeyRepositoryError>;
        async fn update_certificate_by_oid(&self, oid: KeyOid, certificate_pem: &str)
            -> Result<Option<StoredKey>, KeyRepositoryError>;
        async fn revoke_by_oid(&self, oid: KeyOid, revoked_at: Timestamp)
            -> Result<Option<StoredKey>, KeyRepositoryError>;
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
            -> Result<Vec<StoredKey>, KeyRepositoryError>;
        async fn rotate_if_due(
            &self,
            previous_oid: KeyOid,
            material: RotationMaterial,
            now: Timestamp,
        ) -> Result<bool, KeyRepositoryError>;
    }
}
