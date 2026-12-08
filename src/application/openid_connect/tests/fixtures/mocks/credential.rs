use identity_domain::client::{
    AddClientCredentialTransaction, ClientCredentialRecord, ClientCredentialRepository,
    ClientCredentialResult, ClientCredentialRevokeResult, ClientCredentialSummary,
    ClientCredentialType, ClientOid, ClientRepositoryError, ClientSecretResult,
    CreateClientSecretTransaction, RevokeClientCredentialTransaction,
};
use mockall::mock;

mock! {
    pub ClientCredentialRepository {}

    #[async_trait::async_trait]
    impl ClientCredentialRepository for ClientCredentialRepository {
        async fn find_active_by_client_oid_and_type(
            &self,
            client_oid: ClientOid,
            kind: ClientCredentialType,
        ) -> Result<Vec<ClientCredentialRecord>, ClientRepositoryError>;
        async fn record_authentication_failure(
            &self,
            client_oid: ClientOid,
        ) -> Result<(), ClientRepositoryError>;
        async fn list_summaries(
            &self,
            client_oid: ClientOid,
        ) -> Result<Vec<ClientCredentialSummary>, ClientRepositoryError>;
        async fn create_secret(
            &self,
            command: CreateClientSecretTransaction,
        ) -> Result<ClientSecretResult, ClientRepositoryError>;
        async fn add_credential(
            &self,
            command: AddClientCredentialTransaction,
        ) -> Result<ClientCredentialResult, ClientRepositoryError>;
        async fn revoke_credential(
            &self,
            command: RevokeClientCredentialTransaction,
        ) -> Result<ClientCredentialRevokeResult, ClientRepositoryError>;
    }
}
