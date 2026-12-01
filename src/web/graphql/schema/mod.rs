use async_graphql::{EmptySubscription, Schema};
use modules::{MutationRoot, QueryRoot};

pub(crate) mod access;
pub(crate) mod authorization;
pub(crate) mod connection;
mod context;
mod error;
mod global_id;
mod limits;
pub(crate) mod management_guard;
mod modules;
mod scalar;

pub use context::RequestContext;

pub type ApiSchema = Schema<QueryRoot, MutationRoot, EmptySubscription>;

pub const RESOURCE_AUDIENCE: &str = "urn:identity:graphql";

pub fn build_schema(max_depth: usize, max_complexity: usize) -> ApiSchema {
    Schema::build(
        QueryRoot::default(),
        MutationRoot::default(),
        EmptySubscription,
    )
    .extension(limits::QueryLimits {
        max_depth,
        max_complexity,
        max_aliases: max_complexity,
    })
    .finish()
}
