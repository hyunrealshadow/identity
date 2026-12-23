//! What management reads of the email settings. A secret is reported only as
//! stored or not.

use strum::IntoEnumIterator;
use uuid::Uuid;

use super::{EmailDeliveryGroup, EmailPolicyGroup, EmailTemplateGroup};
use crate::{
    email::{
        EmailTemplate, EmailTemplateKind, EmailTemplatePreviewScenario, built_in_template,
        effective_template,
        settings::{
            EmailDeliverySettings, EmailPolicySettings, EmailTemplatesSettings, SmtpAuthentication,
            SmtpSecurity, Xoauth2Grant,
        },
    },
    setting::{SettingGroup, SettingsSnapshot, management::EditableSettingsView},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailAuthenticationMethod {
    None,
    Password,
    Xoauth2,
}

/// SMTP authentication as an operator sees it: secrets only as "stored".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailAuthenticationView {
    pub method: EmailAuthenticationMethod,
    pub username: Option<String>,
    pub password_set: bool,
    pub token_endpoint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_set: bool,
    pub grant: Option<Xoauth2Grant>,
    pub refresh_token_set: bool,
    pub scope: Option<String>,
}

impl<S> From<&SmtpAuthentication<S>> for EmailAuthenticationView {
    fn from(authentication: &SmtpAuthentication<S>) -> Self {
        let none = Self {
            method: EmailAuthenticationMethod::None,
            username: None,
            password_set: false,
            token_endpoint: None,
            client_id: None,
            client_secret_set: false,
            grant: None,
            refresh_token_set: false,
            scope: None,
        };
        match authentication {
            SmtpAuthentication::None => none,
            SmtpAuthentication::Password { username, .. } => Self {
                method: EmailAuthenticationMethod::Password,
                username: Some(username.clone()),
                password_set: true,
                ..none
            },
            SmtpAuthentication::Xoauth2(oauth) => Self {
                method: EmailAuthenticationMethod::Xoauth2,
                username: Some(oauth.username.clone()),
                token_endpoint: Some(oauth.token_endpoint.clone()),
                client_id: Some(oauth.client_id.clone()),
                client_secret_set: oauth.client_secret.is_some(),
                grant: Some(oauth.grant),
                refresh_token_set: oauth.refresh_token.is_some(),
                scope: oauth.scope.clone(),
                ..none
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailDeliveryView {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub security: SmtpSecurity,
    pub sender_address: String,
    pub sender_name: Option<String>,
    pub authentication: EmailAuthenticationView,
    /// Enabled with a server and a sender: email can be sent.
    pub configured: bool,
    pub version: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailTemplateView {
    pub kind: EmailTemplateKind,
    pub variables: &'static [&'static str],
    pub preview_scenarios: &'static [EmailTemplatePreviewScenario],
    /// Whether an operator replaced the built-in template.
    pub customized: bool,
    /// The template that is sent.
    pub template: EmailTemplate,
    pub built_in: EmailTemplate,
    pub version: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailSettingsView {
    pub delivery: EmailDeliveryView,
    pub policy: EditableSettingsView<EmailPolicySettings>,
    pub templates: Vec<EmailTemplateView>,
}

impl From<&SettingsSnapshot> for EmailSettingsView {
    fn from(snapshot: &SettingsSnapshot) -> Self {
        let delivery = snapshot.section::<EmailDeliverySettings>();
        let EmailTemplatesSettings(templates) = snapshot.section();
        Self {
            delivery: EmailDeliveryView {
                enabled: delivery.enabled,
                host: delivery.host.clone(),
                port: delivery.port,
                security: delivery.security,
                sender_address: delivery.sender_address.clone(),
                sender_name: delivery.sender_name.clone(),
                authentication: EmailAuthenticationView::from(&delivery.authentication),
                configured: delivery.is_configured(),
                version: EmailDeliveryGroup.version(snapshot),
            },
            policy: EditableSettingsView::of(EmailPolicyGroup, snapshot),
            templates: EmailTemplateKind::iter()
                .map(|kind| {
                    let (template, customized) = effective_template(&templates, kind);
                    EmailTemplateView {
                        kind,
                        variables: kind.variables(),
                        preview_scenarios: kind.preview_scenarios(),
                        customized,
                        template,
                        built_in: built_in_template(kind),
                        version: EmailTemplateGroup(kind).version(snapshot),
                    }
                })
                .collect(),
        }
    }
}
