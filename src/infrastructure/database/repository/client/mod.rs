//! Consolidated PostgreSQL client and client-credential repositories.

pub(crate) mod authority;
mod codec;
mod credential;
mod login_runtime;
pub(crate) mod openid_connect_row;
mod read;
mod registration;
mod write;

use async_trait::async_trait;
use identity_domain::{
    authentication::SessionOid,
    client::{
        AddClientCredentialTransaction, ClientCredentialOid, ClientCredentialRecord,
        ClientCredentialRepository, ClientCredentialResult, ClientCredentialRevokeResult,
        ClientCredentialSummary, ClientCredentialType, ClientFilter, ClientOid, ClientQuery,
        ClientRepository, ClientRepositoryError, ClientSecretResult, ClientStateTransaction,
        CreateClientSecretTransaction, CreateClientTransaction, IssueClientSecret,
        LoginRotationPolicy, LoginRuntimeConfig, OpenIdConnectClient,
        OpenIdConnectClientRegistration, RevokeClientCredentialTransaction,
        UpdateClientTransaction,
    },
    pagination::Page,
    secret::Stored,
};
use jiff::Timestamp;
use sea_orm::DatabaseConnection;

pub(crate) use authority::{load_client_scope_authority, lock_live_client};
pub(crate) use credential::insert_credential;

pub struct PgClientRepository {
    db: DatabaseConnection,
}

impl PgClientRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl ClientRepository for PgClientRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    async fn find_by_oid(
        &self,
        oid: ClientOid,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        read::find_enabled_by_oid(&self.db, oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_frontchannel_logout_clients_by_session_oid"))]
    async fn find_frontchannel_logout_clients_by_session_oid(
        &self,
        session_oid: SessionOid,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        read::find_logout_clients_by_session_oid(&self.db, session_oid, read::LogoutChannel::Front)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_backchannel_logout_clients_by_session_oid"))]
    async fn find_backchannel_logout_clients_by_session_oid(
        &self,
        session_oid: SessionOid,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        read::find_logout_clients_by_session_oid(&self.db, session_oid, read::LogoutChannel::Back)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.register"))]
    async fn register(
        &self,
        registration: OpenIdConnectClientRegistration,
    ) -> Result<ClientOid, ClientRepositoryError> {
        registration::persist_registration(&self.db, registration, None).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.update_registration"))]
    async fn update_registration(
        &self,
        registration: OpenIdConnectClientRegistration,
        token: &str,
        current_secret: Option<ClientCredentialOid>,
    ) -> Result<(), ClientRepositoryError> {
        registration::persist_registration(
            &self.db,
            registration,
            Some((token.to_owned(), current_secret)),
        )
        .await
        .map(|_| ())
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_registration_access_token"))]
    async fn find_by_registration_access_token(
        &self,
        client_oid: ClientOid,
        token: &str,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        registration::find_by_registration_access_token(&self.db, client_oid, token).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "delete_registration_by_oid"))]
    async fn delete_registration_by_oid(
        &self,
        client_oid: ClientOid,
    ) -> Result<(), ClientRepositoryError> {
        registration::delete_registration_by_oid(&self.db, client_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.count"))]
    async fn count_clients(&self, filter: ClientFilter) -> Result<u64, ClientRepositoryError> {
        read::count(&self.db, filter).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.list"))]
    async fn list_clients(
        &self,
        query: ClientQuery,
    ) -> Result<Page<OpenIdConnectClient>, ClientRepositoryError> {
        read::list(&self.db, query).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.find"))]
    async fn find_client(
        &self,
        oid: ClientOid,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        read::find_record(&self.db, oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.find_many"))]
    async fn find_clients(
        &self,
        oids: Vec<ClientOid>,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        read::find_records(&self.db, oids).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.create"))]
    async fn create_client(
        &self,
        command: CreateClientTransaction,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        write::create(&self.db, command).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.update"))]
    async fn update_client(
        &self,
        command: UpdateClientTransaction,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        write::update(&self.db, command).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.state"))]
    async fn set_client_enabled(
        &self,
        command: ClientStateTransaction,
        enabled: bool,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        write::set_enabled(&self.db, command, enabled).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.delete"))]
    async fn delete_client(
        &self,
        command: ClientStateTransaction,
    ) -> Result<ClientOid, ClientRepositoryError> {
        write::delete(&self.db, command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "login_runtime_config"))]
    async fn login_runtime_config(
        &self,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<Option<Stored<LoginRuntimeConfig>>, ClientRepositoryError> {
        login_runtime::login_runtime_config(&self.db, client_oid, now).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "rotate_builtin_if_due"))]
    async fn rotate_builtin_if_due(
        &self,
        now: Timestamp,
        policy: &LoginRotationPolicy,
        issue: &IssueClientSecret,
    ) -> Result<u64, ClientRepositoryError> {
        login_runtime::rotate_builtin_if_due(&self.db, now, policy, issue).await
    }
}

pub struct PgClientCredentialRepository {
    db: DatabaseConnection,
}

impl PgClientCredentialRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl ClientCredentialRepository for PgClientCredentialRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_active_by_client_oid_and_type"))]
    async fn find_active_by_client_oid_and_type(
        &self,
        client_oid: ClientOid,
        kind: ClientCredentialType,
    ) -> Result<Vec<ClientCredentialRecord>, ClientRepositoryError> {
        credential::find_active_by_client_oid_and_type(&self.db, client_oid, kind).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "record_client_authentication_failure"))]
    async fn record_authentication_failure(
        &self,
        client_oid: ClientOid,
    ) -> Result<(), ClientRepositoryError> {
        credential::record_authentication_failure(&self.db, client_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client.credentials"))]
    async fn list_summaries(
        &self,
        client_oid: ClientOid,
    ) -> Result<Vec<ClientCredentialSummary>, ClientRepositoryError> {
        credential::list_summaries(&self.db, client_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.secret.create"))]
    async fn create_secret(
        &self,
        command: CreateClientSecretTransaction,
    ) -> Result<ClientSecretResult, ClientRepositoryError> {
        credential::create_secret(&self.db, command).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.credential.add"))]
    async fn add_credential(
        &self,
        command: AddClientCredentialTransaction,
    ) -> Result<ClientCredentialResult, ClientRepositoryError> {
        credential::add_credential(&self.db, command).await
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "client.credential.revoke"))]
    async fn revoke_credential(
        &self,
        command: RevokeClientCredentialTransaction,
    ) -> Result<ClientCredentialRevokeResult, ClientRepositoryError> {
        credential::revoke_credential(&self.db, command).await
    }
}
