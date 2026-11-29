use serde::{Deserialize, Serialize};

use crate::{
    authentication::password::HashOptions,
    setting::{SettingSection, SettingValidationError},
    user::model::{Argon2Options, Argon2Variant, Argon2Version},
};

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
        match &self.hash_options {
            HashOptions::Argon2(options) => {
                if options.time_cost == 0 {
                    return Err(SettingValidationError::new(
                        "argon2 time_cost must be greater than 0",
                    ));
                }

                if options.memory_cost == 0 {
                    return Err(SettingValidationError::new(
                        "argon2 memory_cost must be greater than 0",
                    ));
                }

                if options.parallelism == 0 {
                    return Err(SettingValidationError::new(
                        "argon2 parallelism must be greater than 0",
                    ));
                }

                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::PasswordSettings;
    use crate::{
        authentication::password::HashOptions,
        setting::{SettingChanges, SettingSection},
        user::model::Argon2Options,
    };

    fn invalid_options(update: impl FnOnce(&mut Argon2Options)) -> PasswordSettings {
        let mut settings = PasswordSettings::default();
        let HashOptions::Argon2(ref mut options) = settings.hash_options;
        update(options);
        settings
    }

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

    #[test]
    fn rejects_zero_time_cost() {
        let result = invalid_options(|options| options.time_cost = 0).validate();

        assert!(matches!(
            result,
            Err(error) if error.message() == "argon2 time_cost must be greater than 0"
        ));
    }

    #[test]
    fn rejects_zero_memory_cost() {
        let result = invalid_options(|options| options.memory_cost = 0).validate();

        assert!(matches!(
            result,
            Err(error) if error.message() == "argon2 memory_cost must be greater than 0"
        ));
    }

    #[test]
    fn rejects_zero_parallelism() {
        let result = invalid_options(|options| options.parallelism = 0).validate();

        assert!(matches!(
            result,
            Err(error) if error.message() == "argon2 parallelism must be greater than 0"
        ));
    }
}
