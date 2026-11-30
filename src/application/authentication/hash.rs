//! Password hashing port for authentication use cases.
//!
//! Concrete implementations live in the infrastructure crate.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::user::model::{Argon2Options, Argon2Variant, Argon2Version, Password};

#[derive(Debug, Error)]
pub enum PasswordHashError {
    #[error("invalid hash options: {0}")]
    InvalidOptions(String),

    #[error("hashing failed: {0}")]
    HashFailed(String),

    #[error("invalid stored hash: {0}")]
    InvalidStoredHash(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyResult {
    Success,
    Failure,
    NeedsRehash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashOptions {
    Argon2(Argon2Options),
}

impl HashOptions {
    /// The Argon2id parameters newly stored password hashes use.
    #[must_use]
    pub const fn argon2id(time_cost: u32, memory_cost_kib: u32, parallelism: u32) -> Self {
        Self::Argon2(Argon2Options {
            variant: Argon2Variant::Argon2id,
            version: Argon2Version::Argon2013,
            time_cost,
            memory_cost: memory_cost_kib,
            parallelism,
        })
    }
}

pub trait PasswordHasher: Send + Sync {
    fn hash(&self, password: &str, options: &HashOptions) -> Result<Password, PasswordHashError>;

    fn verify(
        &self,
        password: &str,
        stored: &Password,
        options: &HashOptions,
    ) -> Result<VerifyResult, PasswordHashError>;
}
