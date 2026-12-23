use super::{AppSettings, SettingRegistrar};
use crate::{
    authentication::settings::{PasswordSettings, SessionSettings, SignInSettings},
    email::settings::{EmailDeliverySettings, EmailPolicySettings, EmailTemplatesSettings},
    install::settings::InstallationSettings,
    openid_connect::settings::OpenIdConnectSettings,
};

/// Declares every persisted setting section. Each belongs to the module that
/// uses it; this is the one list of them all.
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
