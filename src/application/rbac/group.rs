//! User-group management types and localized command values.
//!
//! Query values carry the raw localized metadata; presentation fallback is a
//! pure read concern and never changes identity, authorization version or the
//! stored translation array.

use identity_domain::{
    rbac::{GroupMembershipOid, GroupOid, GroupRoleOid, LocalizedMetadata, LocalizedText, RoleOid},
    user::UserOid,
};
use jiff::Timestamp;
use serde::Serialize;
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

pub const MAX_GROUP_MEMBERSHIPS: usize = 1_000;
pub const MAX_GROUP_ROLES: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    pub name: String,
    pub description: String,
    pub oid: GroupOid,
    pub built_in: bool,
    pub names: Vec<LocalizedText>,
    pub descriptions: Vec<LocalizedText>,
    pub enabled: bool,
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl GroupRecord {
    /// Present raw localized metadata. Fallback selection belongs to the
    /// consumer; display text never becomes a second identity.
    #[must_use]
    pub fn metadata(&self) -> LocalizedMetadata {
        LocalizedMetadata {
            names: self.names.clone(),
            descriptions: self.descriptions.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMembershipRecord {
    pub oid: GroupMembershipOid,
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub granted_by_user_oid: Option<UserOid>,
    pub reason: String,
    pub enabled: bool,
    pub revoked_at: Option<Timestamp>,
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRoleRecord {
    pub oid: GroupRoleOid,
    pub group_oid: GroupOid,
    pub role_oid: RoleOid,
    pub granted_by_user_oid: Option<UserOid>,
    pub reason: String,
    pub enabled: bool,
    pub revoked_at: Option<Timestamp>,
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct GroupFilter {
    pub query: Option<String>,
    pub enabled: Option<bool>,
    pub built_in: Option<bool>,
    /// Restricts the result to groups with an active membership for this user.
    #[serde(serialize_with = "serialize_opt_user_oid")]
    pub user_oid: Option<UserOid>,
    /// Restricts the result to groups with an active binding for this role.
    pub role_oid: Option<RoleOid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
}

impl GroupOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupPageRequest {
    pub filter: GroupFilter,
    pub order: GroupOrder,
    pub page: PageInput,
}

pub type GroupPageItem = PageItem<GroupRecord, Cursor<cursor_kind::Group>>;
pub type GroupPage = Page<GroupRecord, Cursor<cursor_kind::Group>>;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct GroupMembershipFilter {
    pub enabled: Option<bool>,
    #[serde(serialize_with = "serialize_opt_user_oid")]
    pub user_oid: Option<UserOid>,
}

fn serialize_opt_user_oid<S>(value: &Option<UserOid>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    value.map(|oid| oid.as_uuid()).serialize(serializer)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupMembershipOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
}

impl GroupMembershipOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupMembershipPageRequest {
    pub filter: GroupMembershipFilter,
    pub order: GroupMembershipOrder,
    pub page: PageInput,
}

pub type GroupMembershipPageItem =
    PageItem<GroupMembershipRecord, Cursor<cursor_kind::GroupMembership>>;
pub type GroupMembershipPage = Page<GroupMembershipRecord, Cursor<cursor_kind::GroupMembership>>;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct GroupRoleFilter {
    pub enabled: Option<bool>,
    pub role_oid: Option<RoleOid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GroupRoleOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
    RoleNameAsc,
    RoleNameDesc,
}

impl GroupRoleOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
            Self::RoleNameAsc => 2,
            Self::RoleNameDesc => 3,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc | Self::RoleNameDesc)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupRolePageRequest {
    pub filter: GroupRoleFilter,
    pub order: GroupRoleOrder,
    pub page: PageInput,
}

pub type GroupRolePageItem = PageItem<GroupRoleRecord, Cursor<cursor_kind::GroupRole>>;
pub type GroupRolePage = Page<GroupRoleRecord, Cursor<cursor_kind::GroupRole>>;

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

#[derive(Debug, Clone)]
pub struct GroupMembershipMutationResult {
    pub group_oid: GroupOid,
    pub group_version: Uuid,
    pub membership: GroupMembershipRecord,
}

#[derive(Debug, Clone)]
pub struct GroupRoleMutationResult {
    pub group_oid: GroupOid,
    pub group_version: Uuid,
    pub role_oids: Vec<RoleOid>,
    pub added_count: u32,
    pub removed_count: u32,
}

#[derive(Debug, Clone)]
pub struct DeleteGroupResult {
    pub group_oid: GroupOid,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroupRecord {
    pub group: GroupRecord,
    pub joined_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroupPageRequest {
    pub user_oid: UserOid,
    pub order: GroupOrder,
    pub page: PageInput,
}

pub type AccountGroupPageItem = PageItem<AccountGroupRecord, Cursor<cursor_kind::AccountGroup>>;
pub type AccountGroupPage = Page<AccountGroupRecord, Cursor<cursor_kind::AccountGroup>>;
