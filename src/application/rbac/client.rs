//! Client scope assignment commands and page aliases.

use identity_domain::client::model::ClientOid;
use uuid::Uuid;

pub use identity_domain::authorization::{
    ClientScope, ClientScopeAssignment, ClientScopeSetResult, ScopeOrder,
};

use crate::pagination::{Cursor, Page, PageInput, PageItem, cursor_kind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientScopePageRequest {
    pub client_oid: ClientOid,
    pub order: ScopeOrder,
    pub page: PageInput,
}

pub type ClientScopePageItem = PageItem<ClientScope, Cursor<cursor_kind::ClientScope>>;
pub type ClientScopePage = Page<ClientScope, Cursor<cursor_kind::ClientScope>>;

#[derive(Debug, Clone)]
pub struct SetClientScopesCommand {
    pub client_oid: ClientOid,
    /// The complete assignment set. Protocol entries never set
    /// `client_granted`.
    pub scopes: Vec<ClientScopeAssignment>,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}
