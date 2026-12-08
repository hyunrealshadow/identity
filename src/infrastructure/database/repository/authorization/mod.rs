//! PostgreSQL/SeaORM adapters for the authorization bounded context.
//!
//! Exposes four strict 1:1 repositories:
//! - [`PgResourceRepository`] (`ResourceRepository`)
//! - [`PgRoleRepository`] (`RoleRepository`)
//! - [`PgGroupRepository`] (`GroupRepository`)
//! - [`PgAuthorityQueryRepository`] (`AuthorityQueryRepository`)
//!
//! Plus shared `pub(crate)` graph, lifecycle, and management-authority guard
//! helpers used by sibling repositories (`user`, `client`, `oauth_grant`,
//! `key`, `instance_setting`, `seed`, `install`, `owner_bootstrap`).

pub(crate) mod audit;
pub(crate) mod authority_guard;
pub mod authority_query;
pub(crate) mod catalog;
pub(crate) mod delegation;
pub(crate) mod graph;
pub mod group;
pub(crate) mod lifecycle;
pub mod resource;
pub mod role;
pub(crate) mod support;

pub use authority_query::{PgAuthorityQueryRepository, load_user_permission_authority};
pub use group::PgGroupRepository;
pub use resource::PgResourceRepository;
pub use role::PgRoleRepository;
