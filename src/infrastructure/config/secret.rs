use std::{env, fmt, fs};

use serde::Deserialize;

use super::{ConfigResult, invalid_config};

/// One-of file/environment/inline secret source.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSourceConfig {
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

impl fmt::Debug for SecretSourceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretSourceConfig")
            .field("file", &self.file)
            .field("environment", &self.environment)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// The configured origin of a secret.
pub enum SecretSource<'a> {
    File(&'a str),
    Environment(&'a str),
    Inline(&'a str),
}

impl SecretSourceConfig {
    fn configured(&self) -> impl Iterator<Item = SecretSource<'_>> {
        fn present(value: Option<&String>) -> Option<&str> {
            value
                .map(String::as_str)
                .filter(|value| !value.trim().is_empty())
        }
        [
            present(self.file.as_ref()).map(SecretSource::File),
            present(self.environment.as_ref()).map(SecretSource::Environment),
            present(self.token.as_ref()).map(SecretSource::Inline),
        ]
        .into_iter()
        .flatten()
    }

    /// The configured source; blank fields count as absent.
    #[must_use]
    pub fn source(&self) -> Option<SecretSource<'_>> {
        self.configured().next()
    }

    /// Reject configurations without exactly one source, naming `subject`.
    pub(super) fn validate(&self, subject: &str) -> ConfigResult<()> {
        if self.configured().count() == 1 {
            return Ok(());
        }
        Err(invalid_config(format!(
            "{subject} must configure exactly one of file, environment, or token"
        ))
        .into())
    }

    /// Resolve the secret bytes. The caller decides whether a missing secret is
    /// fatal or degrades to redaction.
    pub fn resolve(&self) -> ConfigResult<Option<Vec<u8>>> {
        Ok(match self.source() {
            Some(SecretSource::File(path)) => Some(fs::read(path)?),
            Some(SecretSource::Environment(name)) => env::var(name).ok().map(String::into_bytes),
            Some(SecretSource::Inline(value)) => Some(value.as_bytes().to_vec()),
            None => None,
        })
    }
}
