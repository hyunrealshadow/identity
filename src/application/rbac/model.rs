//! Shared application values for unified RBAC management.

use std::{collections::BTreeSet, fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Typed OID for one global scope catalog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScopeOid(pub Uuid);

impl ScopeOid {
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ScopeOid {
    fn default() -> Self {
        Self::new()
    }
}

impl From<Uuid> for ScopeOid {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl From<ScopeOid> for Uuid {
    fn from(value: ScopeOid) -> Self {
        value.0
    }
}

impl fmt::Display for ScopeOid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for ScopeOid {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(value).map(Self)
    }
}

pub(crate) const MAX_QUERY_FILTER_LENGTH: usize = 255;
pub(crate) const MAX_ROLE_PERMISSIONS: usize = 1_000;
pub(crate) const MAX_USER_ROLES: usize = 100;
pub(crate) const MAX_BATCH_LOOKUPS: usize = 100;
pub(crate) const MAX_SCOPE_ASSIGNMENTS: usize = 1_000;

/// Deduplicate a page-bounded batch lookup and reject oversized input.
pub(crate) fn dedupe_batch_lookups<T: Ord>(
    oids: Vec<T>,
    too_many: impl FnOnce(usize) -> crate::error::AppError,
) -> Result<Vec<T>, crate::error::AppError> {
    let oids = oids.into_iter().collect::<BTreeSet<_>>();
    if oids.len() > MAX_BATCH_LOOKUPS {
        return Err(too_many(MAX_BATCH_LOOKUPS));
    }
    Ok(oids.into_iter().collect())
}
