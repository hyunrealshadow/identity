use serde::{Deserialize, Serialize};

use crate::{
    authentication::password::HashOptions,
    setting::{SettingRange, SettingSection, SettingValidationError},
    user::model::{Argon2Options, Argon2Variant, Argon2Version},
};

pub const ARGON2_TIME_COST_RANGE: SettingRange = SettingRange::new(1, 10);
/// KiB. The lower bound follows the commonly recommended Argon2id minimum.
pub const ARGON2_MEMORY_COST_RANGE: SettingRange = SettingRange::new(19_456, 1_048_576);
pub const ARGON2_PARALLELISM_RANGE: SettingRange = SettingRange::new(1, 16);
/// Days; `0` turns password expiry off.
pub const PASSWORD_MAX_AGE_DAYS_RANGE: SettingRange = SettingRange::new(0, 3_650);
/// Recent passwords a new one may not repeat; `0` turns the check off.
pub const PASSWORD_HISTORY_COUNT_RANGE: SettingRange = SettingRange::new(0, 24);
pub const PASSWORD_MIN_LENGTH_RANGE: SettingRange = SettingRange::new(8, 128);

/// Instance-wide password policy and hashing parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordSettings {
    pub hash_options: HashOptions,
    pub breached_check_enabled: bool,
    /// Days a password stays usable before the next sign-in must replace it.
    /// `0` turns expiry off.
    pub max_age_days: u32,
    /// How many of an account's most recent passwords, the current one included,
    /// a new password may not repeat. `0` turns the check off.
    pub history_count: u32,
    /// Minimum length in characters for newly set passwords.
    pub min_length: u32,
}

impl Default for PasswordSettings {
    fn default() -> Self {
        Self {
            hash_options: HashOptions::Argon2(Argon2Options {
                variant: Argon2Variant::Argon2id,
                version: Argon2Version::Argon2013,
                time_cost: 3,
                memory_cost: 65536,
                parallelism: 4,
            }),
            breached_check_enabled: true,
            max_age_days: 0,
            history_count: 0,
            min_length: 12,
        }
    }
}

impl SettingSection for PasswordSettings {
    const PREFIX: &'static str = "auth.password";
    const OBJECT_FIELDS: &'static [&'static str] = &["hash_options"];

    fn validate(&self) -> Result<(), SettingValidationError> {
        let HashOptions::Argon2(options) = &self.hash_options;
        ARGON2_TIME_COST_RANGE.check(i64::from(options.time_cost), "password_hashing.time_cost")?;
        ARGON2_MEMORY_COST_RANGE.check(
            i64::from(options.memory_cost),
            "password_hashing.memory_cost_kib",
        )?;
        ARGON2_PARALLELISM_RANGE.check(
            i64::from(options.parallelism),
            "password_hashing.parallelism",
        )?;
        PASSWORD_MAX_AGE_DAYS_RANGE.check(i64::from(self.max_age_days), "password_max_age_days")?;
        PASSWORD_HISTORY_COUNT_RANGE
            .check(i64::from(self.history_count), "password_history_count")?;
        PASSWORD_MIN_LENGTH_RANGE.check(i64::from(self.min_length), "password_min_length")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::PasswordSettings;
    use crate::setting::{SettingChanges, SettingSection};

    #[test]
    fn default_password_settings_are_valid() {
        let settings = PasswordSettings::default();
        assert!(settings.validate().is_ok());
        assert!(settings.breached_check_enabled);
        assert_eq!(settings.max_age_days, 0);
        assert_eq!(settings.history_count, 0);
        assert_eq!(settings.min_length, 12);
    }

    #[test]
    fn binds_every_password_key() {
        let defaults = PasswordSettings::default();
        let mut entries = SettingChanges::default()
            .set_section(&defaults)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(
            entries,
            vec![
                (
                    "auth.password.breached_check_enabled".to_owned(),
                    json!(true)
                ),
                (
                    "auth.password.hash_options".to_owned(),
                    serde_json::to_value(&defaults.hash_options).unwrap()
                ),
                ("auth.password.history_count".to_owned(), json!(0)),
                ("auth.password.max_age_days".to_owned(), json!(0)),
                ("auth.password.min_length".to_owned(), json!(12)),
            ]
        );
    }
}
