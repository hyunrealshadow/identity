//! Password hashing port for authentication use cases.
//!
//! Concrete implementations live in the infrastructure crate.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use super::credential_dto::Argon2OptionsDto;
use crate::user::{Argon2Options, Argon2Variant, Argon2Version, Password};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashOptions {
    Argon2(Argon2Options),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HashOptionsDto {
    Argon2(Argon2OptionsDto),
}

impl Serialize for HashOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let dto = match self {
            Self::Argon2(options) => HashOptionsDto::Argon2(Argon2OptionsDto::from(options)),
        };
        dto.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HashOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match HashOptionsDto::deserialize(deserializer)? {
            HashOptionsDto::Argon2(options) => Ok(Self::Argon2(Argon2Options::from(options))),
        }
    }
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::HashOptions;

    #[test]
    fn hash_options_json_round_trips_with_legacy_schema() {
        let options = HashOptions::argon2id(3, 65_536, 4);
        let value = serde_json::to_value(&options).unwrap();
        assert_eq!(
            value,
            json!({
                "argon2": {
                    "variant": "id",
                    "version": "1.3",
                    "time_cost": 3,
                    "memory_cost": 65_536,
                    "parallelism": 4
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<HashOptions>(value).unwrap(),
            options
        );
    }
}
