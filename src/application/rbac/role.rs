//! Business Role management commands and page aliases.

use identity_domain::authorization::{LocalizedMetadata, LocalizedText, RoleOid, ScopeOid};
pub use identity_domain::authorization::{Role, RoleFilter, RoleOrder};
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RolePageRequest {
    pub filter: RoleFilter,
    pub order: RoleOrder,
    pub page: PageInput,
}

pub type RolePageItem = PageItem<Role, Cursor<cursor_kind::Role>>;
pub type RolePage = Page<Role, Cursor<cursor_kind::Role>>;

#[derive(Debug, Clone)]
pub struct CreateRoleCommand {
    /// Independent default name, required even when translations are supplied.
    pub name: String,
    pub description: String,
    pub metadata: Option<LocalizedMetadata>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateRoleCommand {
    pub name: Option<String>,
    pub description: Option<String>,
    pub role_oid: RoleOid,
    /// Replaces the localized names only when supplied. Omission preserves the
    /// locked current names; an explicit empty list is invalid.
    pub names: Option<Vec<LocalizedText>>,
    /// Replaces the localized descriptions only when supplied. Omission
    /// preserves the locked current descriptions; an explicit empty list clears
    /// them.
    pub descriptions: Option<Vec<LocalizedText>>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RoleStateCommand {
    pub role_oid: RoleOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SetRolePermissionsCommand {
    pub role_oid: RoleOid,
    /// Role membership references canonical scope identities.
    pub scope_oids: Vec<ScopeOid>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}
