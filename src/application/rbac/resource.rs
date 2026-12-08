//! API resource management commands and page aliases.

use identity_domain::authorization::ResourceOid;
pub use identity_domain::authorization::{ApiResource, ResourceFilter, ResourceOrder};
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResourcePageRequest {
    pub filter: ResourceFilter,
    pub order: ResourceOrder,
    pub page: PageInput,
}

pub type ResourcePageItem = PageItem<ApiResource, Cursor<cursor_kind::Resource>>;
pub type ResourcePage = Page<ApiResource, Cursor<cursor_kind::Resource>>;

#[derive(Debug, Clone)]
pub struct CreateResourceCommand {
    pub uri: String,
    pub name: String,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateResourceCommand {
    pub resource_oid: ResourceOid,
    pub name: Option<String>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ResourceStateCommand {
    pub resource_oid: ResourceOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}
