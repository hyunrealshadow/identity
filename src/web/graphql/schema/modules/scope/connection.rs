use super::types::ScopeNode;
use crate::graphql::schema::connection::define_connection;
use identity_domain::pagination::cursor_kind;

// Scope rows are already loaded by the collection resolver. Charge each row
// once; in-memory projections and page metadata do not repeat database work.
// Scope relations retain their own costs, multiplied by the parent page size.
define_connection!(flat documented pub(crate) struct ScopeConnection, ScopeEdge, ScopeNode);

define_connection!(
    simple_edge documented pub(crate) struct ScopeEdge,
    cursor_kind::Scope,
    ScopeNode
);

#[cfg(test)]
mod tests;
