pub mod application_origins;
pub mod binding;
pub mod definition;
mod definitions;
pub mod email;
pub mod error;
pub mod management;
pub mod runtime;

pub use binding::{SettingChanges, SettingsSnapshot};
pub use definition::{SettingRange, SettingRegistrar, SettingSection, SettingValidationError};
pub use definitions::{
    AppSettings, DeviceAuthorizationSettings, DynamicRegistrationSettings, EmailDeliverySettings,
    EmailPolicySettings, EmailSecretRef, EmailTemplatesSettings, InstallationSettings,
    OpenIdConnectSettings, PasswordSettings, PushedAuthorizationSettings, SMTP_AUTHENTICATION_KEY,
    SessionSettings, SignInSettings, SmtpAuthentication, SmtpSecurity, TokenLifetimeSettings,
    Xoauth2Grant, Xoauth2Settings, declare_application_settings,
};
pub use error::SettingError;
pub use runtime::{EmailRuntimeSettings, Setting};
