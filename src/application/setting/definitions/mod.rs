mod app;
mod email;
mod installation;
mod openid_connect;
mod password;
mod session;
mod sign_in;

pub use app::AppSettings;
pub use email::{
    EMAIL_LOGIN_MAX_SENDS_RANGE, EMAIL_PASSWORD_RESET_LIFETIME_MINUTES_RANGE,
    EMAIL_REGISTRATION_LIFETIME_MINUTES_RANGE, EMAIL_RESEND_INTERVAL_SECONDS_RANGE,
    EMAIL_SIGN_IN_CODE_LIFETIME_MINUTES_RANGE, EMAIL_USER_INVITATION_LIFETIME_DAYS_RANGE,
    EMAIL_VERIFICATION_LIFETIME_HOURS_RANGE, EMAIL_VERIFICATION_MAX_SENDS_RANGE,
    EMAIL_VERIFICATION_SEND_WINDOW_HOURS_RANGE, EmailDeliverySettings, EmailPolicySettings,
    EmailSecretRef, EmailTemplatesSettings, SMTP_AUTHENTICATION_KEY, SMTP_PORT_RANGE,
    SmtpAuthentication, SmtpSecurity, Xoauth2Grant, Xoauth2Settings,
};
pub use installation::InstallationSettings;
pub use openid_connect::{
    ACCESS_TOKEN_LIFETIME_RANGE, AUTHORIZATION_CODE_LIFETIME_RANGE,
    DEVICE_AUTHORIZATION_LIFETIME_RANGE, DEVICE_POLLING_INTERVAL_RANGE,
    DeviceAuthorizationSettings, DynamicRegistrationSettings, ID_TOKEN_LIFETIME_RANGE,
    OpenIdConnectSettings, PUSHED_AUTHORIZATION_LIFETIME_RANGE, PushedAuthorizationSettings,
    REFRESH_TOKEN_LIFETIME_DAYS_RANGE, TokenLifetimeSettings,
};
pub use password::{
    ARGON2_MEMORY_COST_RANGE, ARGON2_PARALLELISM_RANGE, ARGON2_TIME_COST_RANGE,
    PASSWORD_HISTORY_COUNT_RANGE, PASSWORD_MAX_AGE_DAYS_RANGE, PASSWORD_MIN_LENGTH_RANGE,
    PasswordSettings,
};
pub use session::{
    ELEVATED_AUTHENTICATION_LIFETIME_MINUTES_RANGE, LOGIN_LIFETIME_MINUTES_RANGE,
    RECENT_AUTHENTICATION_LIFETIME_MINUTES_RANGE, SESSION_LIFETIME_HOURS_RANGE, SessionSettings,
};
pub use sign_in::{LOCKOUT_DURATION_MINUTES_RANGE, MAX_FAILED_ATTEMPTS_RANGE, SignInSettings};

use crate::setting::SettingRegistrar;

/// Declares every persisted setting section owned by the application.
pub fn declare_application_settings(registrar: &mut impl SettingRegistrar) {
    registrar.register::<AppSettings>();
    registrar.register::<InstallationSettings>();
    registrar.register::<PasswordSettings>();
    registrar.register::<SignInSettings>();
    registrar.register::<SessionSettings>();
    registrar.register::<OpenIdConnectSettings>();
    registrar.register::<EmailDeliverySettings>();
    registrar.register::<EmailPolicySettings>();
    registrar.register::<EmailTemplatesSettings>();
}
