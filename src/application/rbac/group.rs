//! User-group management commands and page aliases.

pub use identity_domain::authorization::{
    AccountGroup, DeleteGroupResult, Group, GroupFilter, GroupMembership, GroupMembershipFilter,
    GroupMembershipMutationResult, GroupMembershipOrder, GroupOrder, GroupRole, GroupRoleFilter,
    GroupRoleMutationResult, GroupRoleOrder,
};
use identity_domain::{
    authorization::{GroupOid, LocalizedText, RoleOid},
    user::UserOid,
};
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

pub const MAX_GROUP_MEMBERSHIPS: usize = 1_000;
pub const MAX_GROUP_ROLES: usize = 1_000;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupPageRequest {
    pub filter: GroupFilter,
    pub order: GroupOrder,
    pub page: PageInput,
}

pub type GroupPageItem = PageItem<Group, Cursor<cursor_kind::Group>>;
pub type GroupPage = Page<Group, Cursor<cursor_kind::Group>>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupMembershipPageRequest {
    pub filter: identity_domain::authorization::GroupMembershipFilter,
    pub order: GroupMembershipOrder,
    pub page: PageInput,
}

pub type GroupMembershipPageItem = PageItem<GroupMembership, Cursor<cursor_kind::GroupMembership>>;
pub type GroupMembershipPage = Page<GroupMembership, Cursor<cursor_kind::GroupMembership>>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupRolePageRequest {
    pub filter: GroupRoleFilter,
    pub order: GroupRoleOrder,
    pub page: PageInput,
}

pub type GroupRolePageItem = PageItem<GroupRole, Cursor<cursor_kind::GroupRole>>;
pub type GroupRolePage = Page<GroupRole, Cursor<cursor_kind::GroupRole>>;

#[derive(Debug, Clone)]
pub struct CreateGroupCommand {
    pub name: String,
    pub description: String,
    pub names: Vec<LocalizedText>,
    pub descriptions: Vec<LocalizedText>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateGroupCommand {
    pub name: Option<String>,
    pub description: Option<String>,
    pub group_oid: GroupOid,
    pub names: Option<Vec<LocalizedText>>,
    pub descriptions: Option<Vec<LocalizedText>>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GroupStateCommand {
    pub group_oid: GroupOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DeleteGroupCommand {
    pub group_oid: GroupOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AddGroupMemberCommand {
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RemoveGroupMemberCommand {
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SetGroupRolesCommand {
    pub group_oid: GroupOid,
    pub role_oids: Vec<RoleOid>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroupPageRequest {
    pub user_oid: UserOid,
    pub order: GroupOrder,
    pub page: PageInput,
}

pub type AccountGroupPageItem = PageItem<AccountGroup, Cursor<cursor_kind::AccountGroup>>;
pub type AccountGroupPage = Page<AccountGroup, Cursor<cursor_kind::AccountGroup>>;
