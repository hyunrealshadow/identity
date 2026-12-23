use std::error::Error as StdError;

use async_trait::async_trait;
use thiserror::Error;

use super::PseudonymSubject;
use crate::authorization::{ManagementAuthority, ManagementAuthorizationError};

#[derive(Debug, Clone)]
pub struct PseudonymGeneration {
    pub authority: ManagementAuthority,
    pub subject: PseudonymSubject,
}

#[derive(Debug, Error)]
pub enum PseudonymRepositoryError {
    #[error("pseudonym storage failed")]
    Storage(#[source] Box<dyn StdError + Send + Sync>),

    #[error("management authorization failed")]
    Authorization(#[source] ManagementAuthorizationError),

    #[error("security audit write failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync>),
}

#[async_trait]
pub trait PseudonymRepository: Send + Sync {
    /// Rechecks live authority and records the generation in one transaction.
    /// The caller discloses the result only once this succeeds.
    async fn record_generation(
        &self,
        generation: PseudonymGeneration,
    ) -> Result<(), PseudonymRepositoryError>;
}
