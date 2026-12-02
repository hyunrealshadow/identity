use std::fmt;

use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default, Display, AsRefStr)]
#[serde(rename_all = "UPPERCASE")]
#[strum(serialize_all = "UPPERCASE")]
pub enum OtpAlgorithm {
    Sha1,
    #[default]
    Sha256,
    Sha512,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OtpCredentialData {
    pub secret: String,
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u32,
    #[serde(default)]
    pub algorithm: OtpAlgorithm,
    /// Highest TOTP time-step successfully consumed by the verifier.
    #[serde(default)]
    pub last_used_counter: Option<u64>,
}

impl fmt::Debug for OtpCredentialData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OtpCredentialData")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .field("last_used_counter", &self.last_used_counter)
            .finish()
    }
}

fn default_period() -> u32 {
    30
}
