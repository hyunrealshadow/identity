//! Keeping stored secrets under the keys the operator configured: moving
//! them off retired key encryption keys and reporting what each key wraps.

use std::sync::Arc;

use domain::secret::{KekId, SecretRepository, SecretRepositoryError};
use tracing::warn;

use super::SecretSealer;

/// What one rewrap run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RewrapOutcome {
    /// Secrets now wrapped with the active key.
    pub rewrapped: u64,
    /// Secrets changed or deleted by their owner since they were read; a
    /// later run picks up any still under a retired key.
    pub changed: u64,
    /// Secrets that could not be rewrapped; they stay as they were.
    pub failed: u64,
    /// Whether the run reached the last secret under a retired key.
    pub complete: bool,
}

/// How this instance stands to a key encryption key stored secrets use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KekState {
    /// New secrets are wrapped with it.
    Active,
    /// Its secrets are being moved to the active key.
    Retired,
    /// It opens what it wrapped and is neither active nor retired.
    Held,
    /// This instance does not hold it, so it opens none of its secrets.
    Unavailable,
}

impl KekState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Held => "held",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KekStatus {
    pub kid: KekId,
    pub state: KekState,
    pub secrets: u64,
}

/// What the stored secrets use, as this instance sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretStatus {
    /// Every key that wraps stored secrets, and every configured key, by id.
    pub keys: Vec<KekStatus>,
    /// Stored secrets no owner references.
    pub unowned: u64,
}

pub struct SecretMaintenance {
    repository: Arc<dyn SecretRepository>,
    sealer: Arc<SecretSealer>,
}

impl SecretMaintenance {
    pub fn new(repository: Arc<dyn SecretRepository>, sealer: Arc<SecretSealer>) -> Self {
        Self { repository, sealer }
    }

    /// Rewraps the secrets of the retired keys with the active key, `batch`
    /// at a time and at most `max_batches` batches. Each secret is replaced
    /// only if it is still the one read, so owners changing it meanwhile
    /// and other instances running the same job are safe. A secret that
    /// cannot be rewrapped is reported and left for the next run.
    pub async fn rewrap_retired(
        &self,
        batch: u64,
        max_batches: u32,
    ) -> Result<RewrapOutcome, SecretRepositoryError> {
        let retired = self.sealer.retired_kids();
        let mut outcome = RewrapOutcome {
            complete: retired.is_empty(),
            ..RewrapOutcome::default()
        };
        let mut after = None;
        for _ in 0..max_batches {
            if retired.is_empty() {
                break;
            }
            let page = self
                .repository
                .list_wrapped_with(retired, after, batch)
                .await?;
            let Some(last) = page.last() else {
                outcome.complete = true;
                break;
            };
            after = Some(last.reference);
            for sealed in &page {
                match self.sealer.rewrap(sealed) {
                    Ok(Some(rewrapped)) => {
                        if self.repository.replace_wrapping(sealed, &rewrapped).await? {
                            outcome.rewrapped += 1;
                        } else {
                            outcome.changed += 1;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        warn!(
                            secret = %sealed.reference.as_uuid(),
                            kid = sealed.kid.as_str(),
                            reason = error.reason(),
                            "a secret could not be rewrapped"
                        );
                        outcome.failed += 1;
                    }
                }
            }
            if (page.len() as u64) < batch {
                outcome.complete = true;
                break;
            }
        }
        Ok(outcome)
    }

    /// How many secrets each key wraps, how this instance stands to it, and
    /// how many stored secrets no owner references.
    pub async fn status(&self) -> Result<SecretStatus, SecretRepositoryError> {
        let usage = self.repository.kek_usage().await?;
        let mut keys: Vec<KekStatus> = usage
            .into_iter()
            .map(|usage| KekStatus {
                state: self.state_of(&usage.kid),
                kid: usage.kid,
                secrets: usage.secrets,
            })
            .collect();
        let configured =
            std::iter::once(self.sealer.active_kid()).chain(self.sealer.retired_kids());
        for kid in configured {
            if !keys.iter().any(|key| &key.kid == kid) {
                keys.push(KekStatus {
                    kid: kid.clone(),
                    state: self.state_of(kid),
                    secrets: 0,
                });
            }
        }
        keys.sort_by(|a, b| a.kid.cmp(&b.kid));
        Ok(SecretStatus {
            keys,
            unowned: self.repository.count_unowned().await?,
        })
    }

    fn state_of(&self, kid: &KekId) -> KekState {
        if kid == self.sealer.active_kid() {
            KekState::Active
        } else if self.sealer.retired_kids().contains(kid) {
            KekState::Retired
        } else if self.sealer.holds_kid(kid) {
            KekState::Held
        } else {
            KekState::Unavailable
        }
    }
}

#[cfg(test)]
mod tests;
