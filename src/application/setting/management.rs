//! The instance settings an operator reads together: where the instance is
//! served, and the protocol, authentication and session groups.
//!
//! Public addresses and installation facts are read-only here; they are
//! deployment configuration, not runtime preferences. The modules owning the
//! other groups edit them through [`SettingsEditor`].

use jiff::Timestamp;
use uuid::Uuid;

use super::{AppSettings, SettingGroup, SettingsEditor, SettingsSnapshot};
use crate::{
    authentication::settings::{
        AuthenticationSettings, AuthenticationSettingsGroup, SessionSettings, SessionSettingsGroup,
    },
    email::settings::EmailDeliverySettings,
    error::AppError,
    install::settings::InstallationSettings,
    openid_connect::settings::{OpenIdConnectSettings, ProtocolSettingsGroup},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralSettingsView {
    pub issuer: Option<String>,
    pub login_url: Option<String>,
    pub console_url: Option<String>,
    pub initialized_at: Option<Timestamp>,
}

/// One editable group as stored, with its optimistic-lock version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditableSettingsView<T> {
    pub settings: T,
    pub version: Uuid,
}

impl<T> EditableSettingsView<T> {
    #[must_use]
    pub fn of<G: SettingGroup<Value = T>>(group: G, snapshot: &SettingsSnapshot) -> Self {
        Self {
            settings: group.value(snapshot),
            version: group.version(snapshot),
        }
    }
}

/// Replaces one editable group with `settings`.
#[derive(Debug, Clone)]
pub struct UpdateSettingsCommand<T> {
    pub settings: T,
    pub expected_version: Uuid,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSettingsView {
    pub general: GeneralSettingsView,
    pub protocol: EditableSettingsView<OpenIdConnectSettings>,
    pub authentication: EditableSettingsView<AuthenticationSettings>,
    pub session: EditableSettingsView<SessionSettings>,
    /// Email can be sent, which sign-in options that send it need.
    pub email_delivery_configured: bool,
}

impl From<&SettingsSnapshot> for InstanceSettingsView {
    fn from(snapshot: &SettingsSnapshot) -> Self {
        let app = snapshot.section::<AppSettings>();
        Self {
            general: GeneralSettingsView {
                issuer: app.domain,
                login_url: app.login_domain,
                console_url: app.console_domain,
                initialized_at: snapshot.section::<InstallationSettings>().initialized_at,
            },
            protocol: EditableSettingsView::of(ProtocolSettingsGroup, snapshot),
            authentication: EditableSettingsView::of(AuthenticationSettingsGroup, snapshot),
            session: EditableSettingsView::of(SessionSettingsGroup, snapshot),
            email_delivery_configured: snapshot.section::<EmailDeliverySettings>().is_configured(),
        }
    }
}

pub struct InstanceSettingService {
    editor: SettingsEditor,
}

impl InstanceSettingService {
    #[must_use]
    pub const fn new(editor: SettingsEditor) -> Self {
        Self { editor }
    }

    #[tracing::instrument(skip_all, name = "setting.instance.read")]
    pub async fn read(&self) -> Result<InstanceSettingsView, AppError> {
        Ok(InstanceSettingsView::from(&self.editor.load().await?))
    }
}
