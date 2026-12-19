use std::error::Error as StdError;

use async_trait::async_trait;
use thiserror::Error;

use super::{KekId, SealedSecret, SecretRef};

#[derive(Debug, Error)]
pub enum SecretRepositoryError {
    #[error("secret storage failed")]
    Storage(#[source] Box<dyn StdError + Send + Sync>),

    /// A stored row does not describe a sealed secret this version can read.
    #[error("stored secret {0:?} is malformed")]
    Malformed(SecretRef),
}

/// How many stored secrets each key encryption key wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KekUsage {
    pub kid: KekId,
    pub secrets: u64,
}

/// Secrets apart from their owners. Owner repositories write, replace and
/// delete secrets inside their own transactions; this port serves the reads
/// and maintenance that do not belong to one owner.
#[async_trait]
pub trait SecretRepository: Send + Sync {
    /// The stored secrets among `references`, each once, in no particular
    /// order. A reference without a row is left out for the caller to report.
    async fn find_many(
        &self,
        references: &[SecretRef],
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError>;

    /// Secrets wrapped with one of `kids`, ordered by reference and starting
    /// after `after`, at most `limit` of them.
    async fn list_wrapped_with(
        &self,
        kids: &[KekId],
        after: Option<SecretRef>,
        limit: u64,
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError>;

    /// Stores `rewrapped` in place of `previous` only if the row still holds
    /// the wrapped DEK of `previous`. `false` when it was changed or deleted
    /// since it was read.
    async fn replace_wrapping(
        &self,
        previous: &SealedSecret,
        rewrapped: &SealedSecret,
    ) -> Result<bool, SecretRepositoryError>;

    /// Stored secrets per key encryption key, ordered by key id.
    async fn kek_usage(&self) -> Result<Vec<KekUsage>, SecretRepositoryError>;

    /// Stored secrets no owner references: its owner is gone, or holds
    /// another secret for that purpose. Owners write and delete their secrets
    /// in their own transactions, so any such secret is a defect to report.
    async fn count_unowned(&self) -> Result<u64, SecretRepositoryError>;
}
