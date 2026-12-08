//! User groups, memberships and group-role relations.
//!
//! A group is a container for role authority. It never owns permissions
//! directly, never nests another group and never grants inheritance. Memberships
//! and group-role relations have independent identities and UUID versions: a
//! removed relation is tombstoned and a later regrant must use a fresh OID
//! instead of reviving the old record.
//!
//! Built-in group definitions (identity, metadata, state and role set) are
//! immutable at runtime. Their user membership remains manageable by an actor
//! that holds the relevant group permission and stays within its delegation
//! ceiling.

use jiff::Timestamp;
use uuid::Uuid;

use crate::{
    authorization::{
        authority::ManagementAuthority,
        ids::{AuthorizationVersion, GroupMembershipOid, GroupOid, GroupRoleOid, RoleOid},
        metadata::{
            LocalizedMetadata, LocalizedText, LocalizedTextError, MAX_LOCALIZED_DESCRIPTION_LENGTH,
            MAX_LOCALIZED_NAME_LENGTH, canonicalize_locale,
        },
    },
    pagination::PageWindow,
    user::UserOid,
};

pub const MAX_GROUP_REASON_LENGTH: usize = 1_000;

/// Independent default text and optional translations; no default locale is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub oid: GroupOid,
    pub built_in: bool,
    pub name: String,
    pub description: String,
    pub metadata: LocalizedMetadata,
    pub enabled: bool,
    pub version: AuthorizationVersion,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl Group {
    pub fn new(
        oid: GroupOid,
        name: String,
        description: String,
        metadata: LocalizedMetadata,
        created_at: Timestamp,
    ) -> Result<Self, GroupValidationError> {
        validate_group_metadata(&metadata)?;
        let name = validate_group_default(&name, true)?;
        let description = validate_group_default(&description, false)?;
        Ok(Self {
            oid,
            built_in: false,
            name,
            description,
            metadata,
            enabled: true,
            version: AuthorizationVersion::fresh(),
            created_at,
            updated_at: None,
        })
    }

    /// Trusted seed/install constructor for a built-in definition. Runtime
    /// callers never receive this path.
    pub fn built_in(
        oid: GroupOid,
        name: String,
        description: String,
        metadata: LocalizedMetadata,
        created_at: Timestamp,
    ) -> Result<Self, GroupValidationError> {
        let mut group = Self::new(oid, name, description, metadata, created_at)?;
        group.built_in = true;
        Ok(group)
    }

    #[must_use]
    pub fn is_built_in(&self) -> bool {
        self.built_in
    }

    pub fn ensure_definition_mutable(&self) -> Result<(), GroupValidationError> {
        if self.built_in {
            return Err(GroupValidationError::BuiltInDefinition);
        }
        Ok(())
    }

    /// Enable/disable is an authorization change and advances the group version.
    pub fn set_enabled(
        &mut self,
        enabled: bool,
        now: Timestamp,
    ) -> Result<bool, GroupValidationError> {
        self.ensure_definition_mutable()?;
        if self.enabled == enabled {
            return Ok(false);
        }
        self.enabled = enabled;
        self.version = AuthorizationVersion::fresh();
        self.updated_at = Some(now);
        Ok(true)
    }
}

/// Explicit user membership in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMembership {
    pub oid: GroupMembershipOid,
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub granted_by_user_oid: Option<UserOid>,
    pub reason: String,
    pub enabled: bool,
    pub revoked_at: Option<Timestamp>,
    pub version: AuthorizationVersion,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl GroupMembership {
    pub fn new(
        oid: GroupMembershipOid,
        group_oid: GroupOid,
        user_oid: UserOid,
        granted_by_user_oid: Option<UserOid>,
        reason: impl Into<String>,
        created_at: Timestamp,
    ) -> Result<Self, GroupValidationError> {
        let reason = validate_reason(reason)?;
        Ok(Self {
            oid,
            group_oid,
            user_oid,
            granted_by_user_oid,
            reason,
            enabled: true,
            revoked_at: None,
            version: AuthorizationVersion::fresh(),
            created_at,
            updated_at: None,
        })
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.enabled && self.revoked_at.is_none()
    }

    /// Tombstone this relation. The OID is retained and can never be enabled
    /// again; a regrant creates a new relation.
    pub fn revoke(&mut self, now: Timestamp) -> Result<(), GroupLifecycleError> {
        if !self.is_active() {
            return Err(GroupLifecycleError::AlreadyRevoked);
        }
        self.enabled = false;
        self.revoked_at = Some(now);
        self.version = AuthorizationVersion::fresh();
        self.updated_at = Some(now);
        Ok(())
    }
}

/// Explicit group-to-role relation. Built-in groups define these as immutable
/// definitions; membership of the relation is managed separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRole {
    pub oid: GroupRoleOid,
    pub group_oid: GroupOid,
    pub role_oid: RoleOid,
    pub granted_by_user_oid: Option<UserOid>,
    pub reason: String,
    pub enabled: bool,
    pub revoked_at: Option<Timestamp>,
    pub version: AuthorizationVersion,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl GroupRole {
    pub fn new(
        oid: GroupRoleOid,
        group_oid: GroupOid,
        role_oid: RoleOid,
        granted_by_user_oid: Option<UserOid>,
        reason: impl Into<String>,
        created_at: Timestamp,
    ) -> Result<Self, GroupValidationError> {
        let reason = validate_reason(reason)?;
        Ok(Self {
            oid,
            group_oid,
            role_oid,
            granted_by_user_oid,
            reason,
            enabled: true,
            revoked_at: None,
            version: AuthorizationVersion::fresh(),
            created_at,
            updated_at: None,
        })
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.enabled && self.revoked_at.is_none()
    }

    pub fn revoke(&mut self, now: Timestamp) -> Result<(), GroupLifecycleError> {
        if !self.is_active() {
            return Err(GroupLifecycleError::AlreadyRevoked);
        }
        self.enabled = false;
        self.revoked_at = Some(now);
        self.version = AuthorizationVersion::fresh();
        self.updated_at = Some(now);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroup {
    pub group: Group,
    pub joined_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct GroupMembershipMutationResult {
    pub group_oid: GroupOid,
    pub group_version: Uuid,
    pub membership: GroupMembership,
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupFilter {
    pub query: Option<String>,
    pub enabled: Option<bool>,
    pub built_in: Option<bool>,
    /// Restricts the result to groups with an active membership for this user.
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

#[derive(Debug, Clone)]
pub struct GroupQuery {
    pub filter: GroupFilter,
    pub order: GroupOrder,
    pub window: PageWindow,
}

#[derive(Debug, Clone)]
pub struct AccountGroupQuery {
    pub user_oid: UserOid,
    pub order: GroupOrder,
    pub window: PageWindow,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GroupMembershipFilter {
    pub enabled: Option<bool>,
    pub user_oid: Option<UserOid>,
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

#[derive(Debug, Clone)]
pub struct GroupMembershipQuery {
    pub group_oid: GroupOid,
    pub filter: GroupMembershipFilter,
    pub order: GroupMembershipOrder,
    pub window: PageWindow,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone)]
pub struct GroupRoleQuery {
    pub group_oid: GroupOid,
    pub filter: GroupRoleFilter,
    pub order: GroupRoleOrder,
    pub window: PageWindow,
}

#[derive(Clone)]
pub struct CreateGroupTransaction {
    pub name: String,
    pub description: String,
    pub group_oid: GroupOid,
    pub names: Vec<LocalizedText>,
    pub descriptions: Vec<LocalizedText>,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct UpdateGroupTransaction {
    pub name: Option<String>,
    pub description: Option<String>,
    pub group_oid: GroupOid,
    pub names: Option<Vec<LocalizedText>>,
    pub descriptions: Option<Vec<LocalizedText>>,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct GroupStateTransaction {
    pub group_oid: GroupOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct DeleteGroupTransaction {
    pub group_oid: GroupOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct AddGroupMemberTransaction {
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct RemoveGroupMemberTransaction {
    pub group_oid: GroupOid,
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct SetGroupRolesTransaction {
    pub group_oid: GroupOid,
    pub role_oids: Vec<RoleOid>,
    pub expected_version: Uuid,
    pub reason: String,
    pub authority: ManagementAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupValidationError {
    #[error("group name is invalid or too long")]
    InvalidName,
    #[error("group description is invalid or too long")]
    InvalidDescription,
    #[error("group locale is invalid")]
    InvalidLocale,
    #[error("the independent default group name is required")]
    NameRequired,
    #[error("a locale may appear only once per text collection")]
    DuplicateLocale,
    #[error("group metadata contains too many entries")]
    TooManyEntries,
    #[error("optional group relationship note exceeds the length limit")]
    InvalidReason,
    #[error("built-in group definitions are immutable")]
    BuiltInDefinition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupLifecycleError {
    #[error("group relation is already revoked")]
    AlreadyRevoked,
}

/// Normalize an optional membership/role audit annotation. A blank value is
/// accepted and stored as an empty string; only over-long supplied text is
/// rejected.
pub fn validate_reason(value: impl Into<String>) -> Result<String, GroupValidationError> {
    let value = value.into();
    let trimmed = value.trim();
    if trimmed.chars().count() > MAX_GROUP_REASON_LENGTH {
        return Err(GroupValidationError::InvalidReason);
    }
    Ok(trimmed.to_owned())
}

/// Validate a complete localized metadata value for a group.
pub fn validate_group_metadata(metadata: &LocalizedMetadata) -> Result<(), GroupValidationError> {
    validate_group_names(&metadata.names)?;
    validate_group_descriptions(&metadata.descriptions)?;
    Ok(())
}

pub fn validate_group_names(entries: &[LocalizedText]) -> Result<(), GroupValidationError> {
    LocalizedMetadata::validate_names(entries)
        .map_err(|error| map_localized_error(error, GroupValidationError::InvalidName))
}

pub fn validate_group_descriptions(entries: &[LocalizedText]) -> Result<(), GroupValidationError> {
    LocalizedMetadata::validate_descriptions(entries)
        .map_err(|error| map_localized_error(error, GroupValidationError::InvalidDescription))
}

fn map_localized_error(
    error: LocalizedTextError,
    invalid_value: GroupValidationError,
) -> GroupValidationError {
    match error {
        LocalizedTextError::InvalidLocale { .. } => GroupValidationError::InvalidLocale,
        LocalizedTextError::DuplicateLocale { .. } => GroupValidationError::DuplicateLocale,
        LocalizedTextError::TooManyEntries { .. } => GroupValidationError::TooManyEntries,
        LocalizedTextError::EmptyName { .. } | LocalizedTextError::TextTooLong { .. } => {
            invalid_value
        }
    }
}

pub fn validate_locale(value: &str) -> Result<(), GroupValidationError> {
    canonicalize_locale(value)
        .map(|_| ())
        .map_err(|_| GroupValidationError::InvalidLocale)
}

/// Validate independent fallback text; translated collections may be empty.
pub fn validate_group_default(value: &str, name: bool) -> Result<String, GroupValidationError> {
    let value = value.trim();
    if name && value.is_empty() {
        return Err(GroupValidationError::NameRequired);
    }
    let (max, error) = if name {
        (MAX_LOCALIZED_NAME_LENGTH, GroupValidationError::InvalidName)
    } else {
        (
            MAX_LOCALIZED_DESCRIPTION_LENGTH,
            GroupValidationError::InvalidDescription,
        )
    };
    if value.chars().count() > max {
        return Err(error);
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::{
        Group, GroupMembership, GroupRole, GroupValidationError, LocalizedMetadata, LocalizedText,
        validate_group_metadata,
    };
    use crate::{
        authorization::ids::{GroupMembershipOid, GroupOid, GroupRoleOid, RoleOid},
        user::UserOid,
    };

    fn metadata(names: &[(&str, &str)], descriptions: &[(&str, &str)]) -> LocalizedMetadata {
        LocalizedMetadata::canonicalize(
            names
                .iter()
                .map(|(locale, value)| LocalizedText::new(*locale, *value))
                .collect(),
            descriptions
                .iter()
                .map(|(locale, value)| LocalizedText::new(*locale, *value))
                .collect(),
        )
        .expect("test metadata should be canonical")
    }

    #[test]
    fn built_in_group_definitions_are_immutable() {
        let metadata = metadata(&[("en-US", "Owner")], &[]);
        let mut group = Group::built_in(
            GroupOid::generate(),
            "Owners".into(),
            "".into(),
            metadata.clone(),
            Timestamp::now(),
        )
        .expect("built-in group");
        assert!(group.ensure_definition_mutable().is_err());
        assert!(matches!(
            group.set_enabled(false, Timestamp::now()),
            Err(GroupValidationError::BuiltInDefinition)
        ));
        assert!(group.enabled);
        assert!(group.built_in);
    }

    #[test]
    fn enabling_an_enabled_group_is_a_noop() {
        let mut group = Group::new(
            GroupOid::generate(),
            "Auditors".into(),
            "".into(),
            metadata(&[("en-US", "Auditors")], &[]),
            Timestamp::now(),
        )
        .expect("custom group");
        let version = group.version;
        assert_eq!(group.set_enabled(true, Timestamp::now()), Ok(false));
        assert_eq!(group.version, version);
    }

    #[test]
    fn blank_membership_and_role_annotation_hydrate_as_empty() {
        let membership = GroupMembership::new(
            GroupMembershipOid::generate(),
            GroupOid::generate(),
            UserOid::generate(),
            None,
            "   ",
            Timestamp::now(),
        )
        .expect("blank membership reason is optional");
        assert_eq!(membership.reason, "");

        let binding = GroupRole::new(
            GroupRoleOid::generate(),
            GroupOid::generate(),
            RoleOid::generate(),
            None,
            "",
            Timestamp::now(),
        )
        .expect("blank role binding reason is optional");
        assert_eq!(binding.reason, "");
    }

    #[test]
    fn group_metadata_rejects_duplicate_aliases_and_allows_no_translations() {
        let duplicate = LocalizedMetadata {
            names: vec![
                LocalizedText::new("en-US", "Owner"),
                LocalizedText::new("en_us", "Owner again"),
            ],
            descriptions: Vec::new(),
        };
        assert!(matches!(
            validate_group_metadata(&duplicate),
            Err(GroupValidationError::DuplicateLocale)
        ));

        assert!(validate_group_metadata(&LocalizedMetadata::default()).is_ok());
    }
}
