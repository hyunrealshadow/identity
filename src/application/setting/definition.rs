use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::error::{AppError, codes::instance};

/// Inclusive bounds shared by persisted section validation and management commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingRange {
    pub min: i64,
    pub max: i64,
}

impl SettingRange {
    #[must_use]
    pub const fn new(min: i64, max: i64) -> Self {
        Self { min, max }
    }

    #[must_use]
    pub const fn contains(self, value: i64) -> bool {
        value >= self.min && value <= self.max
    }

    pub fn check(self, value: i64, field: &'static str) -> Result<(), SettingValidationError> {
        if self.contains(value) {
            return Ok(());
        }
        Err(SettingValidationError::OutOfRange {
            field,
            min: self.min,
            max: self.max,
        })
    }
}

#[derive(Debug, Error)]
pub enum SettingValidationError {
    #[error("{field} must be between {min} and {max}")]
    OutOfRange {
        field: &'static str,
        min: i64,
        max: i64,
    },
    #[error("{0}")]
    Message(String),
}

impl SettingValidationError {
    pub fn new(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    pub fn message(&self) -> String {
        self.to_string()
    }
}

impl From<SettingValidationError> for AppError {
    fn from(error: SettingValidationError) -> Self {
        match error {
            SettingValidationError::OutOfRange { field, min, max } => {
                instance::error::SettingOutOfRange::new(min, max).with_field(field)
            }
            SettingValidationError::Message(message) => {
                Self::internal(std::io::Error::other(message))
            }
        }
    }
}

/// A strongly typed group of settings bound from the keys under `PREFIX`.
///
/// Each leaf field is its own dotted storage key (`PREFIX.a.b`), however deeply
/// it is nested. Only the values in `ATOMIC_PATHS` are stored whole. A section
/// must deserialize to its default from an empty object.
pub trait SettingSection:
    Clone + PartialEq + Send + Sync + Serialize + DeserializeOwned + Default + 'static
{
    const PREFIX: &'static str;

    /// Paths below `PREFIX` whose value is stored whole at its own key; the
    /// empty path stores the entire section at `PREFIX`.
    ///
    /// Reserved for values whose set of fields varies: an enum with data or a
    /// map. Writes never delete keys, so splitting one would leave the fields
    /// of its previous shape behind. Structs with fixed fields are split.
    const ATOMIC_PATHS: &'static [&'static str] = &[];

    fn validate(&self) -> Result<(), SettingValidationError> {
        Ok(())
    }
}

/// Declarative registration sink implemented by the infrastructure settings
/// resolver. Application code declares the setting sections it owns without
/// knowing how they are loaded, cached, or merged.
pub trait SettingRegistrar {
    fn register<T: SettingSection>(&mut self);
}
