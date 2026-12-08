//! PostgreSQL security audit persistence (`audit` table).

mod codec;
mod query;
mod writer;

pub use identity_application::audit::{AuditRequestContext, as_system, with_actor, with_request};
pub use query::PgAuditQueryRepository;
pub use writer::{record, record_standalone};
