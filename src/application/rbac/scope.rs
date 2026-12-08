//! Global scope catalog management commands and page aliases.

use identity_domain::authorization::{LocalizedText, ResourceOid, ScopeOid};
pub use identity_domain::authorization::{Scope, ScopeFilter, ScopeOrder};
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScopePageRequest {
    pub filter: ScopeFilter,
    pub order: ScopeOrder,
    pub page: PageInput,
}

pub type ScopePageItem = PageItem<Scope, Cursor<cursor_kind::Scope>>;
pub type ScopePage = Page<Scope, Cursor<cursor_kind::Scope>>;

#[derive(Debug, Clone)]
pub struct CreateScopeCommand {
    /// Every custom scope is owned by an API resource.
    pub resource_oid: ResourceOid,
    pub code: String,
    pub name: String,
    pub names: Vec<LocalizedText>,
    pub description: String,
    pub descriptions: Vec<LocalizedText>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScopeStateCommand {
    pub scope_oid: ScopeOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateScopeCommand {
    pub scope_oid: ScopeOid,
    pub name: Option<String>,
    pub names: Option<Vec<LocalizedText>>,
    pub description: Option<String>,
    pub descriptions: Option<Vec<LocalizedText>>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}
