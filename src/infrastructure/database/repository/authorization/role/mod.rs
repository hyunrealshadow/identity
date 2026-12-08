//! PostgreSQL/SeaORM implementation of [`RoleRepository`].

mod definition;
pub(crate) mod user_role;

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        AssignUserRolesTransaction, AuthorizationRepositoryError, CreateRoleTransaction,
        RevokeUserRolesTransaction, Role, RoleFilter, RoleOid, RoleQuery, RoleRepository,
        RoleStateTransaction, SetRolePermissionsTransaction, UpdateRoleTransaction,
        UserRoleMutationResult, UserRolePageData, UserRoleQuery,
    },
    pagination::Page,
};
use sea_orm::DatabaseConnection;

pub struct PgRoleRepository {
    pub(super) db: DatabaseConnection,
}

impl PgRoleRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl RoleRepository for PgRoleRepository {
    async fn count_roles(&self, filter: RoleFilter) -> Result<u64, AuthorizationRepositoryError> {
        self.role_count(filter).await
    }

    async fn list_roles(
        &self,
        query: RoleQuery,
    ) -> Result<Page<Role>, AuthorizationRepositoryError> {
        self.role_list(query).await
    }

    async fn find_role(&self, oid: RoleOid) -> Result<Option<Role>, AuthorizationRepositoryError> {
        self.role_find(oid).await
    }

    async fn find_roles(
        &self,
        oids: Vec<RoleOid>,
    ) -> Result<Vec<Role>, AuthorizationRepositoryError> {
        self.roles_find(oids).await
    }

    async fn create_role(
        &self,
        command: CreateRoleTransaction,
    ) -> Result<Role, AuthorizationRepositoryError> {
        self.role_create(command).await
    }

    async fn update_role(
        &self,
        command: UpdateRoleTransaction,
    ) -> Result<Role, AuthorizationRepositoryError> {
        self.role_update(command).await
    }

    async fn set_role_enabled(
        &self,
        command: RoleStateTransaction,
        enabled: bool,
    ) -> Result<Role, AuthorizationRepositoryError> {
        self.role_set_enabled(command, enabled).await
    }

    async fn set_role_permissions(
        &self,
        command: SetRolePermissionsTransaction,
    ) -> Result<Role, AuthorizationRepositoryError> {
        self.role_set_permissions(command).await
    }

    async fn list_user_roles(
        &self,
        query: UserRoleQuery,
    ) -> Result<UserRolePageData, AuthorizationRepositoryError> {
        self.user_role_list(query).await
    }

    async fn assign_user_roles(
        &self,
        command: AssignUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, AuthorizationRepositoryError> {
        self.user_role_assign(command).await
    }

    async fn revoke_user_roles(
        &self,
        command: RevokeUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, AuthorizationRepositoryError> {
        self.user_role_revoke(command).await
    }
}
