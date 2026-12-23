use std::error::Error as StdError;

use async_trait::async_trait;
use thiserror::Error;
use uuid::Uuid;

use super::{PseudonymSubject, PseudonymSubjectKind};
use crate::authorization::{ManagementAuthority, ManagementAuthorizationError};

/// Which way an identifier and its pseudonym were converted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PseudonymConversionKind {
    /// The pseudonyms of a known object were computed.
    Generate,
    /// The object behind a pseudonym was found.
    Resolve,
}

/// A conversion about to be disclosed to `authority`.
#[derive(Debug, Clone)]
pub struct PseudonymConversion {
    pub authority: ManagementAuthority,
    pub kind: PseudonymConversionKind,
    pub subject: PseudonymSubject,
}

#[derive(Debug, Error)]
pub enum PseudonymRepositoryError {
    #[error("pseudonym subject lookup failed")]
    Storage(#[source] Box<dyn StdError + Send + Sync>),

    #[error("management authorization failed")]
    Authorization(#[source] ManagementAuthorizationError),

    #[error("security audit write failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync>),
}

#[async_trait]
pub trait PseudonymRepository: Send + Sync {
    /// Up to `limit` OIDs of `kind` that follow `after`, in ascending order.
    async fn list_subject_oids(
        &self,
        kind: PseudonymSubjectKind,
        after: Option<Uuid>,
        limit: u64,
    ) -> Result<Vec<Uuid>, PseudonymRepositoryError>;

    /// Rechecks live authority and records the conversion in one transaction.
    /// The caller discloses the result only once this succeeds.
    async fn record_conversion(
        &self,
        conversion: PseudonymConversion,
    ) -> Result<(), PseudonymRepositoryError>;
}
