//! Email delivery, policy and templates, each versioned and written as one
//! unit under its own scopes.

mod mutation;
mod query;
mod types;

pub(crate) use mutation::EmailMutation;
pub(crate) use query::EmailQuery;
