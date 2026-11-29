mod app;
mod email;
mod installation;
mod openid_connect;
mod password;
mod session;
mod sign_in;

pub use app::AppSettings;
pub use email::{
    EmailDeliverySettings, EmailPolicySettings, EmailSecret, EmailTemplatesSettings,
    SmtpAuthentication, SmtpSecurity, Xoauth2Grant, Xoauth2Settings,
};
pub use installation::InstallationSettings;
pub use openid_connect::{
    DeviceAuthorizationSettings, DynamicRegistrationSettings, OpenIdConnectSettings,
    PushedAuthorizationSettings, TokenLifetimeSettings,
};
pub use password::PasswordSettings;
pub use session::SessionSettings;
pub use sign_in::SignInSettings;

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
