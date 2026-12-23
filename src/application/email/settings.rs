//! Email delivery, email policy, and email template settings.

use std::time::Duration;

use identity_domain::{
    authentication::challenge::DeliveryPolicy,
    secret::{HoldsSecret, SecretPurpose, SecretRef},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    email::template::EmailTemplates,
    setting::{Setting, SettingRange, SettingSection, SettingValidationError},
};

pub const SMTP_PORT_RANGE: SettingRange = SettingRange::new(1, 65_535);
pub const EMAIL_SIGN_IN_CODE_LIFETIME_MINUTES_RANGE: SettingRange = SettingRange::new(1, 60);
pub const EMAIL_PASSWORD_RESET_LIFETIME_MINUTES_RANGE: SettingRange = SettingRange::new(5, 120);
pub const EMAIL_REGISTRATION_LIFETIME_MINUTES_RANGE: SettingRange = SettingRange::new(5, 120);
pub const EMAIL_VERIFICATION_LIFETIME_HOURS_RANGE: SettingRange = SettingRange::new(1, 168);
pub const EMAIL_USER_INVITATION_LIFETIME_DAYS_RANGE: SettingRange = SettingRange::new(1, 30);
pub const EMAIL_RESEND_INTERVAL_SECONDS_RANGE: SettingRange = SettingRange::new(15, 600);
pub const EMAIL_LOGIN_MAX_SENDS_RANGE: SettingRange = SettingRange::new(1, 20);
pub const EMAIL_VERIFICATION_MAX_SENDS_RANGE: SettingRange = SettingRange::new(1, 20);
pub const EMAIL_VERIFICATION_SEND_WINDOW_HOURS_RANGE: SettingRange = SettingRange::new(1, 168);

/// How the email delivery settings hold a secret: a reference to the secret
/// stored apart, owned by the setting row of [`SMTP_AUTHENTICATION_KEY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSecretRef {
    secret_ref: Uuid,
}

impl From<SecretRef> for EmailSecretRef {
    fn from(reference: SecretRef) -> Self {
        Self {
            secret_ref: reference.as_uuid(),
        }
    }
}

impl From<EmailSecretRef> for SecretRef {
    fn from(reference: EmailSecretRef) -> Self {
        Self::from_uuid(reference.secret_ref)
    }
}

/// The setting row holding the SMTP authentication, and with it every
/// secret of the email delivery settings.
pub const SMTP_AUTHENTICATION_KEY: &str = "email.delivery.authentication";

/// How the SMTP connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpSecurity {
    /// TLS from the first byte (usually port 465).
    Tls,
    /// Plain connection upgraded with STARTTLS, which is required (usually
    /// port 587).
    #[default]
    StartTls,
    /// No transport security; only for a relay on a trusted network.
    None,
}

/// How an OAuth access token for XOAUTH2 is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Xoauth2Grant {
    /// Exchange a stored refresh token issued to the mailbox user.
    #[default]
    RefreshToken,
    /// Authenticate as the OAuth client itself.
    ClientCredentials,
}

/// XOAUTH2 settings holding each secret as `S`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Xoauth2Settings<S = EmailSecretRef> {
    /// The mailbox the access token is for.
    pub username: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub client_secret: Option<S>,
    pub grant: Xoauth2Grant,
    pub refresh_token: Option<S>,
    /// Space-separated scopes requested with the token, if the provider needs them.
    pub scope: Option<String>,
}

impl<S> std::fmt::Debug for Xoauth2Settings<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Xoauth2Settings")
            .field("username", &self.username)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("client_secret_set", &self.client_secret.is_some())
            .field("grant", &self.grant)
            .field("refresh_token_set", &self.refresh_token.is_some())
            .field("scope", &self.scope)
            .finish()
    }
}

/// SMTP authentication holding each secret as `S`: a reference as stored,
/// the plaintext while sending.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum SmtpAuthentication<S = EmailSecretRef> {
    /// An unauthenticated relay.
    #[default]
    None,
    /// `AUTH PLAIN` / `AUTH LOGIN` with a username and password.
    Password { username: String, password: S },
    /// `AUTH XOAUTH2` with an OAuth 2.0 access token.
    Xoauth2(Xoauth2Settings<S>),
}

impl<S> std::fmt::Debug for SmtpAuthentication<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Password { username, .. } => f
                .debug_struct("Password")
                .field("username", username)
                .finish_non_exhaustive(),
            Self::Xoauth2(oauth) => f.debug_tuple("Xoauth2").field(oauth).finish(),
        }
    }
}

impl<S> HoldsSecret<S> for SmtpAuthentication<S> {
    type Holding<T> = SmtpAuthentication<T>;

    fn try_map_secrets<T, E>(
        self,
        mut map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<SmtpAuthentication<T>, E> {
        Ok(match self {
            Self::None => SmtpAuthentication::None,
            Self::Password { username, password } => SmtpAuthentication::Password {
                username,
                password: map(SecretPurpose::SmtpPassword, password)?,
            },
            Self::Xoauth2(oauth) => SmtpAuthentication::Xoauth2(Xoauth2Settings {
                username: oauth.username,
                token_endpoint: oauth.token_endpoint,
                client_id: oauth.client_id,
                client_secret: oauth
                    .client_secret
                    .map(|secret| map(SecretPurpose::SmtpOauthClientSecret, secret))
                    .transpose()?,
                grant: oauth.grant,
                refresh_token: oauth
                    .refresh_token
                    .map(|secret| map(SecretPurpose::SmtpOauthRefreshToken, secret))
                    .transpose()?,
                scope: oauth.scope,
            }),
        })
    }
}

impl<S: Clone> SmtpAuthentication<S> {
    /// Each secret held, with what it is for.
    #[must_use]
    pub fn secrets(&self) -> Vec<(SecretPurpose, S)> {
        let mut secrets = Vec::new();
        let _ = self.clone().try_map_secrets(|purpose, secret| {
            secrets.push((purpose, secret));
            Ok::<_, std::convert::Infallible>(())
        });
        secrets
    }
}

/// The SMTP server this instance sends email through, holding each secret
/// as `S`. The section stores references; sending needs them opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailDeliverySettings<S = EmailSecretRef> {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub sender_address: String,
    pub sender_name: Option<String>,
    pub authentication: SmtpAuthentication<S>,
}

impl<S> Default for EmailDeliverySettings<S> {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 587,
            security: SmtpSecurity::StartTls,
            sender_address: String::new(),
            sender_name: None,
            authentication: SmtpAuthentication::None,
        }
    }
}

impl<S> EmailDeliverySettings<S> {
    /// Whether email can be sent at all.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.enabled && !self.host.trim().is_empty() && !self.sender_address.trim().is_empty()
    }
}

impl<S> HoldsSecret<S> for EmailDeliverySettings<S> {
    type Holding<T> = EmailDeliverySettings<T>;

    fn try_map_secrets<T, E>(
        self,
        map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<EmailDeliverySettings<T>, E> {
        Ok(EmailDeliverySettings {
            enabled: self.enabled,
            host: self.host,
            port: self.port,
            security: self.security,
            sender_address: self.sender_address,
            sender_name: self.sender_name,
            authentication: self.authentication.try_map_secrets(map)?,
        })
    }
}

impl SettingSection for EmailDeliverySettings {
    const PREFIX: &'static str = "email.delivery";
    const ATOMIC_PATHS: &'static [&'static str] = &["authentication"];

    fn validate(&self) -> Result<(), SettingValidationError> {
        SMTP_PORT_RANGE.check(i64::from(self.port), "port")?;
        // Each stored field is checked against the defaults of the others, so
        // rules spanning several fields (an enabled server needs a host) are
        // enforced by the management command instead.
        if let SmtpAuthentication::Xoauth2(oauth) = &self.authentication
            && oauth.grant == Xoauth2Grant::RefreshToken
            && oauth.refresh_token.is_none()
        {
            return Err(SettingValidationError::new(
                "the refresh token grant needs a refresh token",
            ));
        }
        Ok(())
    }
}

/// Operator replacements of the built-in email templates.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EmailTemplatesSettings(pub EmailTemplates);

impl SettingSection for EmailTemplatesSettings {
    const PREFIX: &'static str = "email.templates";
    const ATOMIC_PATHS: &'static [&'static str] = &[""];

    fn validate(&self) -> Result<(), SettingValidationError> {
        for template in self.0.values() {
            template
                .validate_structure()
                .map_err(|error| SettingValidationError::new(error.to_string()))?;
        }
        Ok(())
    }
}

/// Lifetimes, resend cadence, and send limits for outbound system emails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailPolicySettings {
    pub sign_in_code_lifetime_minutes: u32,
    pub password_reset_lifetime_minutes: u32,
    pub registration_lifetime_minutes: u32,
    pub email_verification_lifetime_hours: u32,
    pub user_invitation_lifetime_days: u32,
    pub resend_interval_seconds: u32,
    pub login_max_sends: u32,
    pub verification_max_sends: u32,
    pub verification_send_window_hours: u32,
}

impl Default for EmailPolicySettings {
    fn default() -> Self {
        Self {
            sign_in_code_lifetime_minutes: 10,
            password_reset_lifetime_minutes: 15,
            registration_lifetime_minutes: 15,
            email_verification_lifetime_hours: 24,
            user_invitation_lifetime_days: 7,
            resend_interval_seconds: 60,
            login_max_sends: 5,
            verification_max_sends: 5,
            verification_send_window_hours: 24,
        }
    }
}

impl EmailPolicySettings {
    #[must_use]
    pub const fn sign_in_code_lifetime(&self) -> Duration {
        Duration::from_secs(self.sign_in_code_lifetime_minutes as u64 * 60)
    }

    #[must_use]
    pub const fn password_reset_lifetime(&self) -> Duration {
        Duration::from_secs(self.password_reset_lifetime_minutes as u64 * 60)
    }

    #[must_use]
    pub const fn registration_lifetime(&self) -> Duration {
        Duration::from_secs(self.registration_lifetime_minutes as u64 * 60)
    }

    #[must_use]
    pub const fn email_verification_lifetime(&self) -> Duration {
        Duration::from_secs(self.email_verification_lifetime_hours as u64 * 3_600)
    }

    #[must_use]
    pub const fn user_invitation_lifetime(&self) -> Duration {
        Duration::from_secs(self.user_invitation_lifetime_days as u64 * 86_400)
    }

    #[must_use]
    pub const fn resend_interval(&self) -> Duration {
        Duration::from_secs(self.resend_interval_seconds as u64)
    }

    #[must_use]
    pub fn login_delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy {
            resend_interval: self.resend_interval(),
            max_sends: Some(i32::try_from(self.login_max_sends).unwrap_or(5)),
            window: None,
        }
    }

    #[must_use]
    pub fn verification_delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy {
            resend_interval: self.resend_interval(),
            max_sends: Some(i32::try_from(self.verification_max_sends).unwrap_or(5)),
            window: Some(Duration::from_secs(
                u64::from(self.verification_send_window_hours) * 3_600,
            )),
        }
    }

    #[must_use]
    pub const fn invitation_delivery_policy(&self) -> DeliveryPolicy {
        DeliveryPolicy {
            resend_interval: self.resend_interval(),
            max_sends: None,
            window: None,
        }
    }
}

impl SettingSection for EmailPolicySettings {
    const PREFIX: &'static str = "email.policy";

    fn validate(&self) -> Result<(), SettingValidationError> {
        EMAIL_SIGN_IN_CODE_LIFETIME_MINUTES_RANGE.check(
            i64::from(self.sign_in_code_lifetime_minutes),
            "sign_in_code_lifetime_minutes",
        )?;
        EMAIL_PASSWORD_RESET_LIFETIME_MINUTES_RANGE.check(
            i64::from(self.password_reset_lifetime_minutes),
            "password_reset_lifetime_minutes",
        )?;
        EMAIL_REGISTRATION_LIFETIME_MINUTES_RANGE.check(
            i64::from(self.registration_lifetime_minutes),
            "registration_lifetime_minutes",
        )?;
        EMAIL_VERIFICATION_LIFETIME_HOURS_RANGE.check(
            i64::from(self.email_verification_lifetime_hours),
            "email_verification_lifetime_hours",
        )?;
        EMAIL_USER_INVITATION_LIFETIME_DAYS_RANGE.check(
            i64::from(self.user_invitation_lifetime_days),
            "user_invitation_lifetime_days",
        )?;
        EMAIL_RESEND_INTERVAL_SECONDS_RANGE.check(
            i64::from(self.resend_interval_seconds),
            "resend_interval_seconds",
        )?;
        EMAIL_LOGIN_MAX_SENDS_RANGE.check(i64::from(self.login_max_sends), "login_max_sends")?;
        EMAIL_VERIFICATION_MAX_SENDS_RANGE.check(
            i64::from(self.verification_max_sends),
            "verification_max_sends",
        )?;
        EMAIL_VERIFICATION_SEND_WINDOW_HOURS_RANGE.check(
            i64::from(self.verification_send_window_hours),
            "verification_send_window_hours",
        )?;
        Ok(())
    }
}

/// Live email settings shared by flows that enqueue or send outbound email.
#[derive(Clone, Default)]
pub struct EmailRuntimeSettings {
    pub delivery: Setting<EmailDeliverySettings>,
    pub policy: Setting<EmailPolicySettings>,
    pub templates: Setting<EmailTemplatesSettings>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_policy_defaults_and_durations_match_baseline() {
        let policy = EmailPolicySettings::default();
        assert!(policy.validate().is_ok());
        assert_eq!(policy.sign_in_code_lifetime(), Duration::from_secs(10 * 60));
        assert_eq!(
            policy.password_reset_lifetime(),
            Duration::from_secs(15 * 60)
        );
        assert_eq!(policy.registration_lifetime(), Duration::from_secs(15 * 60));
        assert_eq!(
            policy.email_verification_lifetime(),
            Duration::from_secs(24 * 3_600)
        );
        assert_eq!(
            policy.user_invitation_lifetime(),
            Duration::from_secs(7 * 86_400)
        );
        assert_eq!(policy.resend_interval(), Duration::from_secs(60));
        assert_eq!(policy.login_delivery_policy().max_sends, Some(5));
        assert_eq!(
            policy.verification_delivery_policy().window,
            Some(Duration::from_secs(24 * 3_600))
        );
        assert_eq!(policy.invitation_delivery_policy().max_sends, None);
    }
}
