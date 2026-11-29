use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

#[derive(Debug, Error)]
#[error("{message}")]
pub struct SettingValidationError {
    message: String,
}

impl SettingValidationError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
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
