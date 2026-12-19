use identity_domain::{
    authentication::SessionOid,
    client::{
        ClientFilter, ClientOid, ClientQuery, ClientRepository, ClientRepositoryError,
        ClientStateTransaction, CreateClientTransaction, LoginRotationPolicy, LoginRuntimeConfig,
        OpenIdConnectClient, OpenIdConnectClientRegistration, UpdateClientTransaction,
    },
    pagination::Page,
};
use jiff::Timestamp;
use mockall::mock;

mock! {
    pub ClientRepository {}

    #[async_trait::async_trait]
    impl ClientRepository for ClientRepository {
        async fn find_by_oid(
            &self,
            oid: ClientOid,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError>;
        async fn find_frontchannel_logout_clients_by_session_oid(
            &self,
            session_oid: SessionOid,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError>;
        async fn find_backchannel_logout_clients_by_session_oid(
            &self,
            session_oid: SessionOid,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError>;
        async fn register(
            &self,
            registration: OpenIdConnectClientRegistration,
        ) -> Result<ClientOid, ClientRepositoryError>;
        async fn update_registration(
            &self,
            registration: OpenIdConnectClientRegistration,
            token: &str,
            current_secret: Option<identity_domain::client::ClientCredentialOid>,
        ) -> Result<(), ClientRepositoryError>;
        async fn find_by_registration_access_token(
            &self,
            client_oid: ClientOid,
            token: &str,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError>;
        async fn delete_registration_by_oid(
            &self,
            client_oid: ClientOid,
        ) -> Result<(), ClientRepositoryError>;
        async fn count_clients(&self, filter: ClientFilter) -> Result<u64, ClientRepositoryError>;
        async fn list_clients(
            &self,
            query: ClientQuery,
        ) -> Result<Page<OpenIdConnectClient>, ClientRepositoryError>;
        async fn find_client(
            &self,
            oid: ClientOid,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError>;
        async fn find_clients(
            &self,
            oids: Vec<ClientOid>,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError>;
        async fn create_client(
            &self,
            command: CreateClientTransaction,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError>;
        async fn update_client(
            &self,
            command: UpdateClientTransaction,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError>;
        async fn set_client_enabled(
            &self,
            command: ClientStateTransaction,
            enabled: bool,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError>;
        async fn delete_client(
            &self,
            command: ClientStateTransaction,
        ) -> Result<ClientOid, ClientRepositoryError>;
        async fn login_runtime_config(
            &self,
            client_oid: ClientOid,
            now: Timestamp,
        ) -> Result<Option<identity_domain::secret::Stored<LoginRuntimeConfig>>, ClientRepositoryError>;
        async fn rotate_builtin_if_due(
            &self,
            now: Timestamp,
            policy: &LoginRotationPolicy,
            issue: &identity_domain::client::IssueClientSecret,
        ) -> Result<u64, ClientRepositoryError>;
    }
}
