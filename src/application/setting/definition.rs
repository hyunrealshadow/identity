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

/// A strongly typed group of settings stored under `PREFIX`.
///
/// By default, each leaf field becomes its own dotted storage key (`PREFIX.a.b`)
/// while fields listed in `OBJECT_FIELDS` stay stored as a single JSON object.
/// When `ROOT_VALUE` is `true`, the whole value is stored directly at `PREFIX`.
pub trait SettingSection:
    Clone + PartialEq + Send + Sync + Serialize + DeserializeOwned + Default + 'static
{
    const PREFIX: &'static str;

    /// Object-valued fields stored at their own key instead of being split
    /// into keys for every child field.
    const OBJECT_FIELDS: &'static [&'static str] = &[];

    /// Stores the serialized value directly at `PREFIX` rather than splitting
    /// its fields into child keys (e.g., dynamic maps such as `email.templates`).
    const ROOT_VALUE: bool = false;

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
