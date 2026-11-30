use serde::{Deserialize, Serialize};

use crate::setting::{SettingRange, SettingSection, SettingValidationError};

pub const MAX_FAILED_ATTEMPTS_RANGE: SettingRange = SettingRange::new(3, 20);
pub const LOCKOUT_DURATION_MINUTES_RANGE: SettingRange = SettingRange::new(1, 1_440);

/// Instance-wide interactive sign-in, self-service recovery, and lockout rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SignInSettings {
    /// Whether sign-in may reveal that an entered email or username has no
    /// account. When disallowed, every identifier continues to the password step
    /// and a failed password does not say which of the two was wrong.
    pub identifier_enumeration_allowed: bool,
    /// Whether an account with a verified email address may sign in with a
    /// one-time code or link sent to it, instead of its password. Offered only
    /// while email delivery is configured.
    pub email_sign_in_enabled: bool,
    /// Whether someone who forgot their password may replace it from the
    /// sign-in flow with a one-time link sent to the account's verified email
    /// address. Offered only while email delivery is configured.
    pub password_reset_enabled: bool,
    /// Whether someone without an account may create one from the sign-in flow.
    /// The email address is verified with an emailed link before the account
    /// exists, so it is offered only while email delivery is configured.
    pub registration_enabled: bool,
    /// Consecutive failed attempts before locking an account or ending an OTP
    /// login flow.
    pub max_failed_attempts: u32,
    /// Minutes an account stays locked after reaching the failed-attempt limit.
    pub lockout_duration_minutes: u32,
}

impl Default for SignInSettings {
    fn default() -> Self {
        Self {
            identifier_enumeration_allowed: true,
            email_sign_in_enabled: false,
            password_reset_enabled: true,
            registration_enabled: false,
            max_failed_attempts: 5,
            lockout_duration_minutes: 15,
        }
    }
}

impl SignInSettings {
    #[must_use]
    pub const fn max_failed_attempts_limit(&self) -> i32 {
        if self.max_failed_attempts > i32::MAX as u32 {
            i32::MAX
        } else if self.max_failed_attempts == 0 {
            1
        } else {
            self.max_failed_attempts as i32
        }
    }

    #[must_use]
    pub const fn lockout_duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs((self.lockout_duration_minutes as u64) * 60)
    }
}

impl SettingSection for SignInSettings {
    const PREFIX: &'static str = "auth.login";
    const OBJECT_FIELDS: &'static [&'static str] = &[];

    fn validate(&self) -> Result<(), SettingValidationError> {
        MAX_FAILED_ATTEMPTS_RANGE
            .check(i64::from(self.max_failed_attempts), "max_failed_attempts")?;
        LOCKOUT_DURATION_MINUTES_RANGE.check(
            i64::from(self.lockout_duration_minutes),
            "lockout_duration_minutes",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::SignInSettings;
    use crate::setting::{SettingChanges, SettingSection};

    #[test]
    fn binds_every_sign_in_key() {
        let defaults = SignInSettings::default();
        assert!(defaults.identifier_enumeration_allowed);
        assert!(!defaults.email_sign_in_enabled);
        assert!(defaults.password_reset_enabled);
        assert!(!defaults.registration_enabled);
        assert_eq!(defaults.max_failed_attempts, 5);
        assert_eq!(defaults.lockout_duration_minutes, 15);
        assert!(defaults.validate().is_ok());

        let mut entries = SettingChanges::default()
            .set_section(&defaults)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(
            entries,
            vec![
                ("auth.login.email_sign_in_enabled".to_owned(), json!(false)),
                (
                    "auth.login.identifier_enumeration_allowed".to_owned(),
                    json!(true)
                ),
                ("auth.login.lockout_duration_minutes".to_owned(), json!(15)),
                ("auth.login.max_failed_attempts".to_owned(), json!(5)),
                ("auth.login.password_reset_enabled".to_owned(), json!(true)),
                ("auth.login.registration_enabled".to_owned(), json!(false)),
            ]
        );
    }
}
