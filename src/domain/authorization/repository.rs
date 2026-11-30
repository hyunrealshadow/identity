//! Foundation repository ports for management authorization.
//!
//! Application code depends on these ports. Infrastructure adapters own SQL and
//! transactions, map storage failures to [`ManagementRepositoryError`] and
//! return business outcomes (not SQL text) for missing/tombstoned/conflicting
//! records.

use std::error::Error as StdError;

use crate::{
    authorization::authority::{ClientScopeAuthority, UserPermissionAuthority},
    client::model::ClientOid,
    user::UserOid,
};

#[derive(Debug, thiserror::Error)]
pub enum ManagementRepositoryError {
    #[error("management authorization storage failure")]
    Storage(#[source] Box<dyn StdError + Send + Sync + 'static>),
    #[error("persisted management authorization record is malformed")]
    CorruptRecord,
    #[error("authorization audit could not be appended")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync + 'static>),
}

/// Live management authority of users and clients.
#[async_trait::async_trait]
pub trait ManagementAuthorityRepository: Send + Sync {
    /// Effective whole-user management permission authority.
    ///
    /// Adapters must compute the union of active direct-role and group-role
    /// permissions and validate trusted built-in permission identities.
    async fn find_user_permission_authority(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserPermissionAuthority>, ManagementRepositoryError>;

    /// Live machine management ceiling for one client and the first-party
    /// GraphQL resource. `None` means the client does not exist.
    async fn find_client_scope_authority(
        &self,
        client_oid: ClientOid,
    ) -> Result<Option<ClientScopeAuthority>, ManagementRepositoryError>;
}
