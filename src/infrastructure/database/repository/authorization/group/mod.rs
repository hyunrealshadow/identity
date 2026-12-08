//! PostgreSQL/SeaORM implementation of [`GroupRepository`].

mod authority;
mod mutation;
mod query;
mod support;

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        AccountGroup, AccountGroupQuery, AddGroupMemberTransaction, CreateGroupTransaction,
        DeleteGroupResult, DeleteGroupTransaction, Group, GroupFilter, GroupMembership,
        GroupMembershipMutationResult, GroupMembershipQuery, GroupOid, GroupQuery, GroupRepository,
        GroupRepositoryError, GroupRole, GroupRoleMutationResult, GroupRoleQuery,
        GroupStateTransaction, RemoveGroupMemberTransaction, SetGroupRolesTransaction,
        UpdateGroupTransaction,
    },
    pagination::Page,
    user::UserOid,
};
use sea_orm::DatabaseConnection;

pub struct PgGroupRepository {
    pub(super) db: DatabaseConnection,
}

impl PgGroupRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl GroupRepository for PgGroupRepository {
    async fn count_groups(&self, filter: GroupFilter) -> Result<u64, GroupRepositoryError> {
        self.group_count(filter).await
    }

    async fn list_groups(&self, query: GroupQuery) -> Result<Page<Group>, GroupRepositoryError> {
        self.group_list(query).await
    }

    async fn find_group(&self, oid: GroupOid) -> Result<Option<Group>, GroupRepositoryError> {
        self.group_find(oid).await
    }

    async fn find_groups(&self, oids: Vec<GroupOid>) -> Result<Vec<Group>, GroupRepositoryError> {
        self.groups_find(oids).await
    }

    async fn count_account_groups(&self, user_oid: UserOid) -> Result<u64, GroupRepositoryError> {
        self.account_group_count(user_oid).await
    }

    async fn list_account_groups(
        &self,
        query: AccountGroupQuery,
    ) -> Result<Page<AccountGroup>, GroupRepositoryError> {
        self.account_group_list(query).await
    }

    async fn list_group_memberships(
        &self,
        query: GroupMembershipQuery,
    ) -> Result<Page<GroupMembership>, GroupRepositoryError> {
        self.membership_list(query).await
    }

    async fn list_group_roles(
        &self,
        query: GroupRoleQuery,
    ) -> Result<Page<GroupRole>, GroupRepositoryError> {
        self.role_list(query).await
    }

    async fn create_group(
        &self,
        command: CreateGroupTransaction,
    ) -> Result<Group, GroupRepositoryError> {
        self.group_create(command).await
    }

    async fn update_group(
        &self,
        command: UpdateGroupTransaction,
    ) -> Result<Group, GroupRepositoryError> {
        self.group_update(command).await
    }

    async fn set_group_enabled(
        &self,
        command: GroupStateTransaction,
        enabled: bool,
    ) -> Result<Group, GroupRepositoryError> {
        self.group_set_enabled(command, enabled).await
    }

    async fn delete_group(
        &self,
        command: DeleteGroupTransaction,
    ) -> Result<DeleteGroupResult, GroupRepositoryError> {
        self.group_delete(command).await
    }

    async fn add_group_member(
        &self,
        command: AddGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupRepositoryError> {
        self.membership_add(command).await
    }

    async fn remove_group_member(
        &self,
        command: RemoveGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupRepositoryError> {
        self.membership_remove(command).await
    }

    async fn set_group_roles(
        &self,
        command: SetGroupRolesTransaction,
    ) -> Result<GroupRoleMutationResult, GroupRepositoryError> {
        self.roles_set(command).await
    }
}
