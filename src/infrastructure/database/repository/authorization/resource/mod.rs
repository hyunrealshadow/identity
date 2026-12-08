//! PostgreSQL/SeaORM implementation of [`ResourceRepository`].

mod client_scope;
mod definition;
mod scope;

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        ApiResource, AuthorizationRepositoryError, ClientScope, ClientScopeQuery,
        ClientScopeSetResult, CreateResourceTransaction, CreateScopeTransaction, ResourceOid,
        ResourceQuery, ResourceRepository, ResourceStateTransaction, Scope, ScopeFilter, ScopeOid,
        ScopeQuery, ScopeStateTransaction, SetClientScopesTransaction, UpdateResourceTransaction,
        UpdateScopeTransaction,
    },
    client::model::ClientOid,
    pagination::Page,
};
use sea_orm::DatabaseConnection;

pub struct PgResourceRepository {
    pub(super) db: DatabaseConnection,
}

impl PgResourceRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl ResourceRepository for PgResourceRepository {
    async fn list_resources(
        &self,
        query: ResourceQuery,
    ) -> Result<Page<ApiResource>, AuthorizationRepositoryError> {
        self.resource_list(query).await
    }

    async fn find_resource(
        &self,
        oid: ResourceOid,
    ) -> Result<Option<ApiResource>, AuthorizationRepositoryError> {
        self.resource_find(oid).await
    }

    async fn create_resource(
        &self,
        command: CreateResourceTransaction,
    ) -> Result<ApiResource, AuthorizationRepositoryError> {
        self.resource_create(command).await
    }

    async fn update_resource(
        &self,
        command: UpdateResourceTransaction,
    ) -> Result<ApiResource, AuthorizationRepositoryError> {
        self.resource_update(command).await
    }

    async fn set_resource_enabled(
        &self,
        command: ResourceStateTransaction,
        enabled: bool,
    ) -> Result<ApiResource, AuthorizationRepositoryError> {
        self.resource_set_enabled(command, enabled).await
    }

    async fn count_scopes(&self, filter: ScopeFilter) -> Result<u64, AuthorizationRepositoryError> {
        self.scope_count(filter).await
    }

    async fn list_scopes(
        &self,
        query: ScopeQuery,
    ) -> Result<Page<Scope>, AuthorizationRepositoryError> {
        self.scope_list(query).await
    }

    async fn find_scope(
        &self,
        oid: ScopeOid,
    ) -> Result<Option<Scope>, AuthorizationRepositoryError> {
        self.scope_find(oid).await
    }

    async fn create_scope(
        &self,
        command: CreateScopeTransaction,
    ) -> Result<Scope, AuthorizationRepositoryError> {
        self.scope_create(command).await
    }

    async fn update_scope(
        &self,
        command: UpdateScopeTransaction,
    ) -> Result<Scope, AuthorizationRepositoryError> {
        self.scope_update(command).await
    }

    async fn set_scope_enabled(
        &self,
        command: ScopeStateTransaction,
        enabled: bool,
    ) -> Result<Scope, AuthorizationRepositoryError> {
        self.scope_set_enabled(command, enabled).await
    }

    async fn count_client_scopes(
        &self,
        client_oid: ClientOid,
    ) -> Result<u64, AuthorizationRepositoryError> {
        self.client_scope_count(client_oid).await
    }

    async fn list_client_scopes(
        &self,
        query: ClientScopeQuery,
    ) -> Result<Page<ClientScope>, AuthorizationRepositoryError> {
        self.client_scope_list(query).await
    }

    async fn set_client_scopes(
        &self,
        command: SetClientScopesTransaction,
    ) -> Result<ClientScopeSetResult, AuthorizationRepositoryError> {
        self.client_scope_set(command).await
    }
}
