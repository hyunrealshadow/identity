//! Email delivery and email template management.
//!
//! Delivery is one versioned group; each template kind is another, holding
//! every locale of that kind. Secrets are never returned by management views
//! and are redacted in the audit log; leaving a secret out of an update keeps
//! the stored one while the method stays the same.

use std::{collections::BTreeMap, sync::Arc};

use serde_json::Value;
use sha2::{Digest, Sha256};
use strum::IntoEnumIterator;
use url::Url;
use uuid::Uuid;
use validator::ValidateEmail;

pub use super::definitions::{
    EMAIL_LOGIN_MAX_SENDS_RANGE, EMAIL_PASSWORD_RESET_LIFETIME_MINUTES_RANGE,
    EMAIL_REGISTRATION_LIFETIME_MINUTES_RANGE, EMAIL_RESEND_INTERVAL_SECONDS_RANGE,
    EMAIL_SIGN_IN_CODE_LIFETIME_MINUTES_RANGE, EMAIL_USER_INVITATION_LIFETIME_DAYS_RANGE,
    EMAIL_VERIFICATION_LIFETIME_HOURS_RANGE, EMAIL_VERIFICATION_MAX_SENDS_RANGE,
    EMAIL_VERIFICATION_SEND_WINDOW_HOURS_RANGE, SMTP_PORT_RANGE,
};
use identity_domain::secret::{HoldsSecret, SealedSecret, SecretError, SecretPurpose};

use super::{
    EmailDeliverySettings, EmailPolicySettings, EmailSecretRef, EmailTemplatesSettings,
    SMTP_AUTHENTICATION_KEY, SettingChanges, SettingSection, SmtpAuthentication, SmtpSecurity,
    Xoauth2Grant, Xoauth2Settings,
    binding::SettingSecretChange,
    management::{
        EditableSettingGroup, EditableSettingsView, InstanceSettingService, InstanceSettingsState,
        UpdateSettingsCommand, validate_client_mutation_id,
    },
};
use crate::{
    authorization::ManagementAuthority,
    email::{
        EmailDelivery, EmailDeliverySource, EmailMessage, EmailSender, EmailTemplate,
        EmailTemplateContent, EmailTemplateKind, EmailTemplatePreviewScenario,
        EmailTemplateRenderError, EmailTemplateRenderer, RenderedEmail, built_in_template,
        effective_template, template::MAX_TEMPLATE_TRANSLATIONS,
    },
    error::{
        AppError,
        codes::{common, instance},
    },
    observability::{BusinessEvent, EventValue},
    secret::SecretSealer,
};

const MAX_HOST_LENGTH: usize = 253;
const MAX_FIELD_LENGTH: usize = 2_048;
const MAX_SECRET_LENGTH: usize = 8_192;

/// What email management needs besides settings storage.
#[derive(Clone)]
pub struct EmailManagementDependencies {
    pub renderer: Arc<dyn EmailTemplateRenderer>,
    pub sender: Arc<dyn EmailSender>,
    /// The delivery settings with their secrets opened, as a test sends them.
    pub delivery: Arc<dyn EmailDeliverySource>,
    /// Seals each newly entered secret for the row that will reference it.
    pub sealer: Arc<SecretSealer>,
}

// ─── Views ───────────────────────────────────────────────────────────────────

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

impl From<&InstanceSettingsState> for EmailSettingsView {
    fn from(state: &InstanceSettingsState) -> Self {
        let delivery = &state.email_delivery;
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
                version: EditableSettingGroup::Email.version(state),
            },
            policy: EditableSettingsView {
                settings: state.email_policy,
                version: EditableSettingGroup::EmailPolicy.version(state),
            },
            templates: EmailTemplateKind::iter()
                .map(|kind| {
                    let (template, customized) = effective_template(&state.email_templates, kind);
                    EmailTemplateView {
                        kind,
                        variables: kind.variables(),
                        preview_scenarios: kind.preview_scenarios(),
                        customized,
                        template,
                        built_in: built_in_template(kind),
                        version: EditableSettingGroup::EmailTemplate(kind).version(state),
                    }
                })
                .collect(),
        }
    }
}

/// The delivery settings as audited: secrets are redacted, so neither their
/// values nor their references are written to the audit journal.
#[must_use]
pub fn email_delivery_audit_values(settings: &EmailDeliverySettings) -> Value {
    fn redact(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    if matches!(
                        name.as_str(),
                        "password" | "client_secret" | "refresh_token"
                    ) && !field.is_null()
                    {
                        *field = Value::String("[redacted]".to_owned());
                    } else {
                        redact(field);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(redact),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(settings).unwrap_or(Value::Null);
    redact(&mut value);
    value
}

fn has_secret(authentication: &SmtpAuthentication) -> bool {
    match authentication {
        SmtpAuthentication::None => false,
        SmtpAuthentication::Password { .. } => true,
        SmtpAuthentication::Xoauth2(oauth) => {
            oauth.client_secret.is_some() || oauth.refresh_token.is_some()
        }
    }
}

/// Whether any SMTP authentication secret was added, replaced, or removed.
/// A secret gets a new reference only when a new value is entered, so a
/// changed reference means one was entered, whatever its value.
#[must_use]
pub fn email_delivery_secrets_changed(
    before: &EmailDeliverySettings,
    after: &EmailDeliverySettings,
) -> bool {
    match (&before.authentication, &after.authentication) {
        (
            SmtpAuthentication::Password { password: a, .. },
            SmtpAuthentication::Password { password: b, .. },
        ) => a != b,
        (SmtpAuthentication::Xoauth2(a), SmtpAuthentication::Xoauth2(b)) => {
            a.client_secret != b.client_secret || a.refresh_token != b.refresh_token
        }
        (a, b) => has_secret(a) || has_secret(b),
    }
}

/// One template kind as audited: the subject of its default content and of
/// each translation, and a digest of each body rather than the body itself.
#[must_use]
pub fn email_template_audit_values(template: Option<&EmailTemplate>) -> Value {
    fn digest(value: &str) -> String {
        let digest = Sha256::digest(value.as_bytes());
        let hex = digest[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("sha256:{hex}")
    }
    fn content(content: &EmailTemplateContent) -> Value {
        serde_json::json!({
            "subject": content.subject,
            "html": digest(&content.html),
        })
    }
    template.map_or(Value::Null, |template| {
        serde_json::json!({
            "default": content(&template.default),
            "translations": template
                .translations
                .iter()
                .map(|(locale, translation)| (locale.clone(), content(translation)))
                .collect::<serde_json::Map<_, _>>(),
        })
    })
}

// ─── Commands ────────────────────────────────────────────────────────────────

/// SMTP authentication to store. A `None` secret keeps the stored one when
/// the method has not changed.
#[derive(Debug, Clone)]
pub enum EmailAuthenticationInput {
    None,
    Password {
        username: String,
        password: Option<String>,
    },
    Xoauth2 {
        username: String,
        token_endpoint: String,
        client_id: String,
        client_secret: Option<String>,
        grant: Xoauth2Grant,
        refresh_token: Option<String>,
        scope: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct UpdateEmailDeliveryCommand {
    pub enabled: bool,
    pub host: String,
    pub port: i64,
    pub security: SmtpSecurity,
    pub sender_address: String,
    pub sender_name: Option<String>,
    pub authentication: EmailAuthenticationInput,
    pub expected_version: Uuid,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateEmailTemplateCommand {
    pub kind: EmailTemplateKind,
    /// The operator's template, or `None` to use the built-in one again.
    pub template: Option<EmailTemplateDraft>,
    pub expected_version: Uuid,
    pub client_mutation_id: Option<String>,
}

/// An operator template as submitted: translations in the order entered.
#[derive(Debug, Clone)]
pub struct EmailTemplateDraft {
    pub default: EmailTemplateContent,
    pub translations: Vec<(String, EmailTemplateContent)>,
}

#[derive(Debug, Clone)]
pub struct SendTestEmailTemplate {
    pub kind: EmailTemplateKind,
    pub locale: Option<String>,
    pub scenario: Option<EmailTemplatePreviewScenario>,
    pub content: EmailTemplateContent,
}

#[derive(Debug, Clone)]
pub struct SendTestEmailCommand {
    pub recipient: String,
    pub locale: String,
    pub template: Option<SendTestEmailTemplate>,
}

fn invalid(error: impl Into<AppError>, field: &str) -> AppError {
    error.into().with_field(field.to_owned())
}

fn trimmed(value: &str) -> String {
    value.trim().to_owned()
}

fn optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn check_length(value: &str, max: usize, field: &str) -> Result<(), AppError> {
    if value.chars().count() > max {
        return Err(instance::error::EmailTemplateTooLong::new(max).with_field(field.to_owned()));
    }
    Ok(())
}

fn required(value: &str, field: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(invalid(instance::error::EmailSettingRequired, field));
    }
    check_length(value, MAX_FIELD_LENGTH, field)
}

fn check_token_endpoint(value: &str) -> Result<(), AppError> {
    let field = "authentication.tokenEndpoint";
    required(value, field)?;
    let url = Url::parse(value)
        .map_err(|_| invalid(instance::error::InvalidEmailTokenEndpoint, field))?;
    // Plain HTTP only reaches a token endpoint on this machine.
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(invalid(instance::error::InvalidEmailTokenEndpoint, field));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(invalid(instance::error::InvalidEmailTokenEndpoint, field));
    }
    Ok(())
}

/// The authentication with each newly entered secret checked.
enum PreparedAuthentication {
    None,
    Password {
        username: String,
        password: Option<String>,
    },
    Xoauth2 {
        settings: Xoauth2Settings<EnteredSecret>,
        client_secret: Option<String>,
        refresh_token: Option<String>,
    },
}

/// A secret of the authentication to store: the stored one kept, or a value
/// entered now.
#[derive(Clone, PartialEq, Eq)]
enum EnteredSecret {
    Kept(EmailSecretRef),
    New(String),
}

impl PreparedAuthentication {
    /// Combine with the stored authentication: secrets left out keep their
    /// stored value while the method stays the same.
    fn resolve(
        self,
        stored: &SmtpAuthentication,
    ) -> Result<SmtpAuthentication<EnteredSecret>, AppError> {
        let entered = |value: Option<String>, stored: Option<&EmailSecretRef>| {
            value
                .map(EnteredSecret::New)
                .or_else(|| stored.copied().map(EnteredSecret::Kept))
        };
        match self {
            Self::None => Ok(SmtpAuthentication::None),
            Self::Password { username, password } => {
                let stored = match stored {
                    SmtpAuthentication::Password { password, .. } => Some(password),
                    _ => None,
                };
                let password = entered(password, stored).ok_or_else(|| {
                    invalid(
                        instance::error::EmailSettingRequired,
                        "authentication.password",
                    )
                })?;
                Ok(SmtpAuthentication::Password { username, password })
            }
            Self::Xoauth2 {
                mut settings,
                client_secret,
                refresh_token,
            } => {
                let stored = match stored {
                    SmtpAuthentication::Xoauth2(stored) => Some(stored),
                    _ => None,
                };
                settings.client_secret = entered(
                    client_secret,
                    stored.and_then(|stored| stored.client_secret.as_ref()),
                );
                settings.refresh_token = match settings.grant {
                    Xoauth2Grant::ClientCredentials => None,
                    Xoauth2Grant::RefreshToken => Some(
                        entered(
                            refresh_token,
                            stored.and_then(|stored| stored.refresh_token.as_ref()),
                        )
                        .ok_or_else(|| {
                            invalid(
                                instance::error::EmailSettingRequired,
                                "authentication.refreshToken",
                            )
                        })?,
                    ),
                };
                Ok(SmtpAuthentication::Xoauth2(settings))
            }
        }
    }
}

/// The authentication to store, holding each secret as a reference: kept
/// secrets keep theirs, and each entered value is sealed for `owner_oid`,
/// the row the authentication is stored in, under a new one. Returns it with
/// the secrets it starts referencing and the stored ones it stops
/// referencing.
fn seal_entered(
    sealer: &SecretSealer,
    owner_oid: Uuid,
    stored: &SmtpAuthentication,
    next: SmtpAuthentication<EnteredSecret>,
) -> Result<(SmtpAuthentication, SettingSecretChange), SecretError> {
    let mut sealed: Vec<SealedSecret> = Vec::new();
    let next = next.try_map_secrets(|purpose, secret| match secret {
        EnteredSecret::Kept(reference) => Ok(reference),
        EnteredSecret::New(value) => {
            let secret = sealer.seal(purpose.owner(owner_oid), purpose, value.as_bytes())?;
            let reference = secret.reference.into();
            sealed.push(secret);
            Ok(reference)
        }
    })?;
    let kept = next.secrets();
    let detached = stored
        .secrets()
        .into_iter()
        .filter(|held| !kept.contains(held))
        .map(|(purpose, reference)| (purpose, reference.into()))
        .collect::<Vec<(SecretPurpose, _)>>();
    Ok((
        next,
        SettingSecretChange {
            key: SMTP_AUTHENTICATION_KEY.to_owned(),
            row_oid: owner_oid,
            stored: sealed,
            detached,
        },
    ))
}

fn check_secret(secret: Option<String>, field: &str) -> Result<Option<String>, AppError> {
    let Some(secret) = secret.filter(|secret| !secret.is_empty()) else {
        return Ok(None);
    };
    if secret.len() > MAX_SECRET_LENGTH {
        return Err(
            instance::error::EmailTemplateTooLong::new(MAX_SECRET_LENGTH)
                .with_field(field.to_owned()),
        );
    }
    Ok(Some(secret))
}

fn prepare_authentication(
    input: EmailAuthenticationInput,
) -> Result<PreparedAuthentication, AppError> {
    Ok(match input {
        EmailAuthenticationInput::None => PreparedAuthentication::None,
        EmailAuthenticationInput::Password { username, password } => {
            let username = trimmed(&username);
            required(&username, "authentication.username")?;
            PreparedAuthentication::Password {
                username,
                password: check_secret(password, "authentication.password")?,
            }
        }
        EmailAuthenticationInput::Xoauth2 {
            username,
            token_endpoint,
            client_id,
            client_secret,
            grant,
            refresh_token,
            scope,
        } => {
            let username = trimmed(&username);
            required(&username, "authentication.username")?;
            let token_endpoint = trimmed(&token_endpoint);
            check_token_endpoint(&token_endpoint)?;
            let client_id = trimmed(&client_id);
            required(&client_id, "authentication.clientId")?;
            let scope = optional(scope);
            if let Some(scope) = &scope {
                check_length(scope, MAX_FIELD_LENGTH, "authentication.scope")?;
            }
            PreparedAuthentication::Xoauth2 {
                settings: Xoauth2Settings {
                    username,
                    token_endpoint,
                    client_id,
                    client_secret: None,
                    grant,
                    refresh_token: None,
                    scope,
                },
                client_secret: check_secret(client_secret, "authentication.clientSecret")?,
                refresh_token: match grant {
                    Xoauth2Grant::RefreshToken => {
                        check_secret(refresh_token, "authentication.refreshToken")?
                    }
                    Xoauth2Grant::ClientCredentials => None,
                },
            }
        }
    })
}

impl InstanceSettingService {
    fn email_dependencies(&self) -> Result<&EmailManagementDependencies, AppError> {
        self.email
            .as_ref()
            .ok_or_else(|| instance::error::EmailDeliveryNotConfigured.into())
    }

    #[tracing::instrument(skip_all, name = "setting.email.read")]
    pub async fn read_email(&self) -> Result<EmailSettingsView, AppError> {
        Ok(EmailSettingsView::from(&self.load().await?))
    }

    #[tracing::instrument(skip_all, name = "setting.email.update")]
    pub async fn update_email_delivery(
        &self,
        authority: &ManagementAuthority,
        command: UpdateEmailDeliveryCommand,
    ) -> Result<EmailSettingsView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            self.email_dependencies()?;
            SMTP_PORT_RANGE.check(command.port, "port")?;
            let host = trimmed(&command.host);
            let sender_address = trimmed(&command.sender_address);
            let sender_name = optional(command.sender_name);
            if command.enabled || !host.is_empty() {
                required(&host, "host")?;
            }
            if host.chars().count() > MAX_HOST_LENGTH || host.contains(char::is_whitespace) {
                return Err(invalid(instance::error::InvalidEmailAddress, "host"));
            }
            if command.enabled || !sender_address.is_empty() {
                required(&sender_address, "sender_address")?;
                if !sender_address.validate_email() {
                    return Err(invalid(
                        instance::error::InvalidEmailAddress,
                        "sender_address",
                    ));
                }
            }
            if let Some(name) = &sender_name {
                check_length(name, 255, "sender_name")?;
            }
            let sealer = Arc::clone(&self.email_dependencies()?.sealer);
            let authentication = prepare_authentication(command.authentication)?;
            let port = u16::try_from(command.port).unwrap_or(587);
            let build = move |state: &InstanceSettingsState| {
                let stored = &state.email_delivery.authentication;
                let owner_oid = state.email_delivery_owner.unwrap_or_else(Uuid::new_v4);
                let (authentication, secrets) =
                    seal_entered(&sealer, owner_oid, stored, authentication.resolve(stored)?)
                        .map_err(|error| AppError::internal_at("setting.email.seal", error))?;
                let next = EmailDeliverySettings {
                    enabled: command.enabled,
                    host,
                    port,
                    security: command.security,
                    sender_address,
                    sender_name,
                    authentication,
                };
                Ok(SettingChanges::default()
                    .set_section(&next)?
                    .with_secrets(secrets))
            };
            self.write(
                authority,
                EditableSettingGroup::Email,
                command.expected_version,
                Box::new(build),
            )
            .await
            .map(|state| EmailSettingsView::from(&state))
        }
        .await;
        self.emit(EditableSettingGroup::Email, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "setting.email_policy.update")]
    pub async fn update_email_policy(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<EmailPolicySettings>,
    ) -> Result<EmailSettingsView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let next = command.settings;
            next.validate()?;
            let build =
                move |_: &InstanceSettingsState| Ok(SettingChanges::default().set_section(&next)?);
            self.write(
                authority,
                EditableSettingGroup::EmailPolicy,
                command.expected_version,
                Box::new(build),
            )
            .await
            .map(|state| EmailSettingsView::from(&state))
        }
        .await;
        self.emit(EditableSettingGroup::EmailPolicy, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "setting.email_template.update", fields(email.template = command.kind.as_str()))]
    pub async fn update_email_template(
        &self,
        authority: &ManagementAuthority,
        command: UpdateEmailTemplateCommand,
    ) -> Result<EmailSettingsView, AppError> {
        let group = EditableSettingGroup::EmailTemplate(command.kind);
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let renderer = Arc::clone(&self.email_dependencies()?.renderer);
            let template = command
                .template
                .map(|draft| check_draft(renderer.as_ref(), command.kind, draft))
                .transpose()?;
            let kind = command.kind;
            let build = move |state: &InstanceSettingsState| {
                let mut templates = state.email_templates.clone();
                match template {
                    Some(template) => templates.insert(kind, template),
                    None => templates.remove(&kind),
                };
                Ok(SettingChanges::default().set_section(&EmailTemplatesSettings(templates))?)
            };
            self.write(authority, group, command.expected_version, Box::new(build))
                .await
                .map(|state| EmailSettingsView::from(&state))
        }
        .await;
        self.emit(group, &result);
        result
    }

    /// Render one language of a draft template with sample values, without
    /// saving it. `locale` is the language previewed; `None` previews the
    /// default content.
    #[tracing::instrument(skip_all, name = "setting.email_template.preview", fields(email.template = kind.as_str()))]
    pub fn preview_email_template(
        &self,
        kind: EmailTemplateKind,
        locale: Option<&str>,
        scenario: Option<EmailTemplatePreviewScenario>,
        content: &EmailTemplateContent,
    ) -> Result<RenderedEmail, AppError> {
        let locale = match locale {
            Some(locale) => Some(canonical_locale(locale, "locale")?),
            None => None,
        };
        let target = kind
            .preview_context(locale.as_deref().unwrap_or("en"), scenario)
            .ok_or_else(|| common::error::InvalidRequest.with_field("scenario"))?;
        let renderer = &self.email_dependencies()?.renderer;
        check_template(
            renderer.as_ref(),
            kind,
            locale.as_deref(),
            Some(&target),
            content,
        )
        .map_err(|check| check.into_error("content."))
    }

    /// Send a short message, or a rendered template draft, with the stored
    /// delivery settings.
    #[tracing::instrument(skip_all, name = "setting.email.test")]
    pub async fn send_test_email(&self, command: SendTestEmailCommand) -> Result<(), AppError> {
        let template_kind = command.template.as_ref().map(|template| template.kind);
        let result = async {
            let dependencies = self.email_dependencies()?;
            let recipient = trimmed(&command.recipient);
            if !recipient.validate_email() {
                return Err(invalid(instance::error::InvalidEmailAddress, "recipient"));
            }
            // Exactly what is stored now, not what this instance last loaded.
            let delivery = dependencies.delivery.reload().await?;
            let settings = match delivery.as_ref() {
                EmailDelivery::Ready(settings) if settings.is_configured() => settings,
                EmailDelivery::Ready(_) => {
                    return Err(instance::error::EmailDeliveryNotConfigured.into());
                }
                EmailDelivery::Unavailable => {
                    return Err(instance::error::TestEmailFailed::new(
                        crate::email::EmailDeliveryError::SecretUnavailable.reason(),
                    )
                    .into());
                }
            };
            let message = prepare_test_message(
                dependencies.renderer.as_ref(),
                recipient,
                &command.locale,
                command.template,
            )?;
            dependencies
                .sender
                .send(settings, message)
                .await
                .map_err(|error| {
                    instance::error::TestEmailFailed::new(error.detail().unwrap_or(error.reason()))
                        .with_source(error)
                })
        }
        .await;
        let mut event = BusinessEvent::business("setting.email.test");
        if let Some(kind) = template_kind {
            event = event.attribute("email.template", EventValue::Text(kind.as_str().to_owned()));
        }
        event = match &result {
            Ok(()) => event.outcome("success"),
            Err(error) => event
                .outcome("failure")
                .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
        };
        self.events.emit(event);
        result
    }
}

fn prepare_test_message(
    renderer: &dyn EmailTemplateRenderer,
    recipient: String,
    locale: &str,
    template: Option<SendTestEmailTemplate>,
) -> Result<EmailMessage, AppError> {
    let Some(template) = template else {
        let locale = if locale.trim().starts_with("zh") {
            "zh-CN"
        } else {
            "en-US"
        };
        return Ok(test_message(recipient, locale));
    };
    let template_locale = match template.locale {
        Some(locale) => Some(canonical_locale(&locale, "template.locale")?),
        None => None,
    };
    let target = template
        .kind
        .preview_context(
            template_locale.as_deref().unwrap_or("en"),
            template.scenario,
        )
        .ok_or_else(|| common::error::InvalidRequest.with_field("template.scenario"))?;
    let rendered = check_template(
        renderer,
        template.kind,
        template_locale.as_deref(),
        Some(&target),
        &template.content,
    )
    .map_err(|check| check.into_error("template.content."))?;
    Ok(EmailMessage {
        to_address: recipient,
        to_name: None,
        subject: rendered.subject,
        html: rendered.html,
    })
}

/// Why a template cannot be saved, tied to the part it concerns.
#[derive(Debug)]
struct TemplateCheck {
    error: AppError,
    part: &'static str,
}

impl TemplateCheck {
    fn into_error(self, prefix: &str) -> AppError {
        self.error.with_field(format!("{prefix}{}", self.part))
    }
}

fn canonical_locale(locale: &str, field: &str) -> Result<String, AppError> {
    identity_domain::authorization::metadata::canonicalize_locale(locale).map_err(|_| {
        instance::error::UnsupportedEmailLocale::new(locale).with_field(field.to_owned())
    })
}

/// Validate every language of a draft and key its translations by canonical
/// language tag. Field paths follow the input: `default.subject`,
/// `translations.<index>.content.html`.
fn check_draft(
    renderer: &dyn EmailTemplateRenderer,
    kind: EmailTemplateKind,
    draft: EmailTemplateDraft,
) -> Result<EmailTemplate, AppError> {
    check_template(renderer, kind, None, None, &draft.default)
        .map_err(|check| check.into_error("default."))?;
    if draft.translations.len() > MAX_TEMPLATE_TRANSLATIONS {
        return Err(
            instance::error::EmailTemplateTooLong::new(MAX_TEMPLATE_TRANSLATIONS)
                .with_field("translations"),
        );
    }
    let mut translations = BTreeMap::new();
    for (index, (locale, content)) in draft.translations.into_iter().enumerate() {
        let locale = canonical_locale(&locale, &format!("translations.{index}.locale"))?;
        check_template(renderer, kind, Some(&locale), None, &content)
            .map_err(|check| check.into_error(&format!("translations.{index}.content.")))?;
        if translations.insert(locale.clone(), content).is_some() {
            return Err(instance::error::DuplicateEmailLocale::new(locale)
                .with_field(format!("translations.{index}.locale")));
        }
    }
    Ok(EmailTemplate {
        default: draft.default,
        translations,
    })
}

fn check_template(
    renderer: &dyn EmailTemplateRenderer,
    kind: EmailTemplateKind,
    locale: Option<&str>,
    target: Option<&Value>,
    content: &EmailTemplateContent,
) -> Result<RenderedEmail, TemplateCheck> {
    if let Err((part, max)) = content.validate_bounds() {
        return Err(TemplateCheck {
            error: instance::error::EmailTemplateTooLong::new(max).into(),
            part,
        });
    }
    for (value, part) in [(&content.subject, "subject"), (&content.html, "html")] {
        if value.trim().is_empty() {
            return Err(TemplateCheck {
                error: instance::error::EmailSettingRequired.into(),
                part,
            });
        }
    }
    let locale = locale.unwrap_or("en");
    let primary = target
        .cloned()
        .unwrap_or_else(|| kind.sample_context(locale));
    let rendered = renderer.render(content, &primary).map_err(
        |EmailTemplateRenderError { part, detail }| TemplateCheck {
            error: instance::error::InvalidEmailTemplate::new(detail).into(),
            part: part.as_str(),
        },
    )?;
    for context in kind.validation_contexts(locale) {
        if context == primary {
            continue;
        }
        renderer.render(content, &context).map_err(
            |EmailTemplateRenderError { part, detail }| TemplateCheck {
                error: instance::error::InvalidEmailTemplate::new(detail).into(),
                part: part.as_str(),
            },
        )?;
    }
    Ok(rendered)
}

fn test_message(recipient: String, locale: &str) -> EmailMessage {
    let (subject, line) = if locale == "zh-CN" {
        ("测试邮件", "这是一封测试邮件，说明邮件发送设置可以正常使用")
    } else {
        (
            "Test email",
            "This is a test email. Your email delivery settings work.",
        )
    };
    EmailMessage {
        to_address: recipient,
        to_name: None,
        subject: subject.to_owned(),
        html: format!("<!doctype html><html lang=\"{locale}\"><body><p>{line}</p></body></html>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::hold_email_delivery_secrets;

    use identity_domain::secret::{SecretOwnerKind, SecretRef};

    use crate::secret::testing::test_sealer;

    fn reference(value: u128) -> EmailSecretRef {
        SecretRef::from_uuid(Uuid::from_u128(value)).into()
    }

    const STORED_SECRET: u128 = 1;
    const STORED_REFRESH: u128 = 2;

    fn kept(value: u128) -> Option<EnteredSecret> {
        Some(EnteredSecret::Kept(reference(value)))
    }

    fn stored_oauth() -> SmtpAuthentication {
        SmtpAuthentication::Xoauth2(Xoauth2Settings {
            username: "mailer@example.com".to_owned(),
            token_endpoint: "https://login.example.com/token".to_owned(),
            client_id: "client".to_owned(),
            client_secret: Some(reference(STORED_SECRET)),
            grant: Xoauth2Grant::RefreshToken,
            refresh_token: Some(reference(STORED_REFRESH)),
            scope: None,
        })
    }

    fn oauth_input(grant: Xoauth2Grant) -> PreparedAuthentication {
        PreparedAuthentication::Xoauth2 {
            settings: Xoauth2Settings {
                username: "mailer@example.com".to_owned(),
                token_endpoint: "https://login.example.com/token".to_owned(),
                client_id: "client".to_owned(),
                client_secret: None,
                grant,
                refresh_token: None,
                scope: None,
            },
            client_secret: None,
            refresh_token: None,
        }
    }

    #[test]
    fn omitted_secrets_keep_the_stored_ones_only_for_the_same_method() {
        let SmtpAuthentication::Xoauth2(kept) = oauth_input(Xoauth2Grant::RefreshToken)
            .resolve(&stored_oauth())
            .unwrap()
        else {
            panic!("expected XOAUTH2");
        };
        assert!(kept.client_secret == self::kept(STORED_SECRET));
        assert!(kept.refresh_token == self::kept(STORED_REFRESH));

        let switched = PreparedAuthentication::Password {
            username: "mailer".to_owned(),
            password: None,
        }
        .resolve(&stored_oauth())
        .unwrap_err();
        assert_eq!(
            switched.code(),
            instance::InstanceErrorCode::EmailSettingRequired as u32
        );

        let missing_refresh = oauth_input(Xoauth2Grant::RefreshToken)
            .resolve(&SmtpAuthentication::None)
            .unwrap_err();
        assert_eq!(
            missing_refresh.code(),
            instance::InstanceErrorCode::EmailSettingRequired as u32
        );
    }

    #[test]
    fn client_credentials_drops_a_stored_refresh_token() {
        let SmtpAuthentication::Xoauth2(next) = oauth_input(Xoauth2Grant::ClientCredentials)
            .resolve(&stored_oauth())
            .unwrap()
        else {
            panic!("expected XOAUTH2");
        };
        assert!(next.refresh_token.is_none());
        assert!(next.client_secret == kept(STORED_SECRET));
    }

    #[test]
    fn an_entered_secret_is_sealed_for_the_row_and_replaces_the_stored_one() {
        let sealer = test_sealer();
        let row = Uuid::from_u128(77);
        let stored = SmtpAuthentication::Password {
            username: "mailer".to_owned(),
            password: reference(STORED_SECRET),
        };
        let entered = PreparedAuthentication::Password {
            username: "mailer".to_owned(),
            password: Some("new-password".to_owned()),
        }
        .resolve(&stored)
        .unwrap();

        let (next, change) = seal_entered(&sealer, row, &stored, entered).unwrap();

        let SmtpAuthentication::Password { password, .. } = &next else {
            panic!("expected a password");
        };
        let [sealed] = change.stored.as_slice() else {
            panic!("expected one sealed secret");
        };
        assert_eq!(SecretRef::from(*password), sealed.reference);
        assert_eq!(sealed.owner.kind, SecretOwnerKind::Setting);
        assert_eq!(sealed.owner.oid, row);
        assert_eq!(sealed.purpose, SecretPurpose::SmtpPassword);
        assert_eq!(change.key, SMTP_AUTHENTICATION_KEY);
        assert_eq!(change.row_oid, row);
        assert_eq!(
            change.detached,
            vec![(SecretPurpose::SmtpPassword, reference(STORED_SECRET).into())]
        );
        let opened = sealer
            .open_record(
                row,
                hold_email_delivery_secrets(
                    EmailDeliverySettings {
                        authentication: next,
                        ..EmailDeliverySettings::default()
                    },
                    &change.stored,
                ),
            )
            .unwrap();
        assert_eq!(
            opened.authentication.secrets(),
            vec![(SecretPurpose::SmtpPassword, "new-password".to_owned())]
        );
    }

    #[test]
    fn kept_secrets_are_not_sealed_again_and_dropped_ones_are_detached() {
        let sealer = test_sealer();
        let row = Uuid::from_u128(77);
        let stored = stored_oauth();

        let (unchanged, change) = seal_entered(
            &sealer,
            row,
            &stored,
            oauth_input(Xoauth2Grant::RefreshToken)
                .resolve(&stored)
                .unwrap(),
        )
        .unwrap();
        assert!(unchanged == stored);
        assert!(change.stored.is_empty() && change.detached.is_empty());

        let (_, change) = seal_entered(
            &sealer,
            row,
            &stored,
            oauth_input(Xoauth2Grant::ClientCredentials)
                .resolve(&stored)
                .unwrap(),
        )
        .unwrap();
        assert!(change.stored.is_empty());
        assert_eq!(
            change.detached,
            vec![(
                SecretPurpose::SmtpOauthRefreshToken,
                reference(STORED_REFRESH).into()
            )]
        );

        let (none, change) = seal_entered(
            &sealer,
            row,
            &stored,
            PreparedAuthentication::None.resolve(&stored).unwrap(),
        )
        .unwrap();
        assert!(none == SmtpAuthentication::None);
        assert_eq!(change.detached.len(), 2);
    }

    #[test]
    fn audited_delivery_values_redact_secrets_and_detect_secret_changes() {
        let before = EmailDeliverySettings {
            authentication: SmtpAuthentication::Password {
                username: "mailer".to_owned(),
                password: reference(1),
            },
            ..EmailDeliverySettings::default()
        };
        let same_secret = EmailDeliverySettings {
            host: "smtp.example.com".to_owned(),
            ..before.clone()
        };
        let replaced_secret = EmailDeliverySettings {
            authentication: SmtpAuthentication::Password {
                username: "mailer".to_owned(),
                password: reference(2),
            },
            ..EmailDeliverySettings::default()
        };
        let audited = email_delivery_audit_values(&before).to_string();
        assert!(!audited.contains(&Uuid::from_u128(1).to_string()));
        assert!(audited.contains("[redacted]"));
        assert!(audited.contains("mailer"));
        assert!(!email_delivery_secrets_changed(&before, &same_secret));
        assert!(email_delivery_secrets_changed(&before, &replaced_secret));
    }

    #[test]
    fn token_endpoints_must_use_https_off_this_machine() {
        assert!(check_token_endpoint("https://oauth2.example.com/token").is_ok());
        assert!(check_token_endpoint("http://localhost:8080/token").is_ok());
        assert!(check_token_endpoint("http://oauth2.example.com/token").is_err());
        assert!(check_token_endpoint("https://user:pass@example.com/token").is_err());
        assert!(check_token_endpoint("token").is_err());
    }

    struct EchoRenderer;

    impl EmailTemplateRenderer for EchoRenderer {
        fn render(
            &self,
            content: &EmailTemplateContent,
            _context: &Value,
        ) -> Result<RenderedEmail, EmailTemplateRenderError> {
            if content.html.contains("{% broken") {
                return Err(EmailTemplateRenderError {
                    part: crate::email::EmailTemplatePart::Html,
                    detail: "unexpected tag".to_owned(),
                });
            }
            Ok(RenderedEmail {
                subject: content.subject.clone(),
                html: content.html.clone(),
            })
        }
    }

    fn page(html: &str) -> EmailTemplateContent {
        EmailTemplateContent {
            subject: "Subject".to_owned(),
            html: html.to_owned(),
        }
    }

    fn field(error: &AppError) -> String {
        error
            .validation()
            .and_then(|validation| validation.fields().first())
            .map(|field| field.field().to_owned())
            .unwrap_or_default()
    }

    #[test]
    fn a_draft_keys_translations_by_canonical_language_tag() {
        let kind = EmailTemplateKind::SignInCode;
        let template = check_draft(
            &EchoRenderer,
            kind,
            EmailTemplateDraft {
                default: page("<p>hi</p>"),
                translations: vec![("zh_cn".to_owned(), page("<p>你好</p>"))],
            },
        )
        .unwrap();
        assert_eq!(template.translations.keys().collect::<Vec<_>>(), ["zh-CN"]);

        let duplicate = check_draft(
            &EchoRenderer,
            kind,
            EmailTemplateDraft {
                default: page("<p>hi</p>"),
                translations: vec![
                    ("zh-CN".to_owned(), page("<p>1</p>")),
                    ("zh_cn".to_owned(), page("<p>2</p>")),
                ],
            },
        )
        .unwrap_err();
        assert_eq!(
            duplicate.code(),
            instance::InstanceErrorCode::DuplicateEmailLocale as u32
        );
        assert_eq!(field(&duplicate), "translations.1.locale");
    }

    #[test]
    fn a_draft_error_names_the_language_and_part() {
        let kind = EmailTemplateKind::SignInCode;
        let broken = check_draft(
            &EchoRenderer,
            kind,
            EmailTemplateDraft {
                default: page("<p>hi</p>"),
                translations: vec![("fr".to_owned(), page("{% broken %}"))],
            },
        )
        .unwrap_err();
        assert_eq!(
            broken.code(),
            instance::InstanceErrorCode::InvalidEmailTemplate as u32
        );
        assert_eq!(field(&broken), "translations.0.content.html");

        let empty = check_draft(
            &EchoRenderer,
            kind,
            EmailTemplateDraft {
                default: page("  "),
                translations: Vec::new(),
            },
        )
        .unwrap_err();
        assert_eq!(field(&empty), "default.html");
    }

    #[test]
    fn prepare_test_message_uses_generic_message_without_template() {
        let message =
            prepare_test_message(&EchoRenderer, "to@example.com".to_owned(), "zh-Hans", None)
                .unwrap();
        assert_eq!(message.to_address, "to@example.com");
        assert_eq!(message.subject, "测试邮件");
        assert!(message.html.contains("lang=\"zh-CN\""));
    }

    #[test]
    fn prepare_test_message_renders_template_draft_and_prefixes_errors() {
        let message = prepare_test_message(
            &EchoRenderer,
            "to@example.com".to_owned(),
            "en-US",
            Some(SendTestEmailTemplate {
                kind: EmailTemplateKind::SignInCode,
                locale: Some("zh_cn".to_owned()),
                scenario: None,
                content: EmailTemplateContent {
                    subject: "Code".to_owned(),
                    html: "<p>Hi</p>".to_owned(),
                },
            }),
        )
        .unwrap();
        assert_eq!(message.subject, "Code");
        assert_eq!(message.html, "<p>Hi</p>");

        let broken = prepare_test_message(
            &EchoRenderer,
            "to@example.com".to_owned(),
            "en-US",
            Some(SendTestEmailTemplate {
                kind: EmailTemplateKind::SignInCode,
                locale: None,
                scenario: None,
                content: page("{% broken %}"),
            }),
        )
        .unwrap_err();
        assert_eq!(field(&broken), "template.content.html");

        let invalid_locale = prepare_test_message(
            &EchoRenderer,
            "to@example.com".to_owned(),
            "en-US",
            Some(SendTestEmailTemplate {
                kind: EmailTemplateKind::SignInCode,
                locale: Some("not a locale".to_owned()),
                scenario: None,
                content: page("<p>Hi</p>"),
            }),
        )
        .unwrap_err();
        assert_eq!(field(&invalid_locale), "template.locale");

        let mismatched_scenario = prepare_test_message(
            &EchoRenderer,
            "to@example.com".to_owned(),
            "en-US",
            Some(SendTestEmailTemplate {
                kind: EmailTemplateKind::PasswordReset,
                locale: None,
                scenario: Some(EmailTemplatePreviewScenario::RegistrationExistingAccount),
                content: page("<p>Hi</p>"),
            }),
        )
        .unwrap_err();
        assert_eq!(field(&mismatched_scenario), "template.scenario");
    }

    struct BranchRenderer;

    impl EmailTemplateRenderer for BranchRenderer {
        fn render(
            &self,
            content: &EmailTemplateContent,
            context: &Value,
        ) -> Result<RenderedEmail, EmailTemplateRenderError> {
            let exists = context
                .get("account_exists")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if exists && content.html.contains("broken_existing") {
                return Err(EmailTemplateRenderError {
                    part: crate::email::EmailTemplatePart::Html,
                    detail: "broken in existing branch".to_owned(),
                });
            }
            let summary = if exists {
                "existing".to_owned()
            } else if context.get("application").is_some_and(Value::is_null) {
                "no_app".to_owned()
            } else {
                context
                    .get("changes_email")
                    .and_then(Value::as_bool)
                    .map_or_else(
                        || "default".to_owned(),
                        |changes| if changes { "change" } else { "current" }.to_owned(),
                    )
            };
            Ok(RenderedEmail {
                subject: content.subject.clone(),
                html: format!("{}:{}", content.html, summary),
            })
        }
    }

    #[test]
    fn check_template_renders_requested_scenario_and_validates_all_branches() {
        let new_account = check_template(
            &BranchRenderer,
            EmailTemplateKind::Registration,
            Some("en-US"),
            EmailTemplateKind::Registration
                .preview_context(
                    "en-US",
                    Some(EmailTemplatePreviewScenario::RegistrationNewAccount),
                )
                .as_ref(),
            &page("<p>reg</p>"),
        )
        .unwrap();
        assert_eq!(new_account.html, "<p>reg</p>:default");

        let existing = check_template(
            &BranchRenderer,
            EmailTemplateKind::Registration,
            Some("en-US"),
            EmailTemplateKind::Registration
                .preview_context(
                    "en-US",
                    Some(EmailTemplatePreviewScenario::RegistrationExistingAccount),
                )
                .as_ref(),
            &page("<p>reg</p>"),
        )
        .unwrap();
        assert_eq!(existing.html, "<p>reg</p>:existing");

        let change_email = check_template(
            &BranchRenderer,
            EmailTemplateKind::EmailVerification,
            Some("en-US"),
            EmailTemplateKind::EmailVerification
                .preview_context(
                    "en-US",
                    Some(EmailTemplatePreviewScenario::EmailVerificationChangeAddress),
                )
                .as_ref(),
            &page("<p>verify</p>"),
        )
        .unwrap();
        assert_eq!(change_email.html, "<p>verify</p>:change");

        let current_email = check_template(
            &BranchRenderer,
            EmailTemplateKind::EmailVerification,
            Some("en-US"),
            EmailTemplateKind::EmailVerification
                .preview_context(
                    "en-US",
                    Some(EmailTemplatePreviewScenario::EmailVerificationCurrentAddress),
                )
                .as_ref(),
            &page("<p>verify</p>"),
        )
        .unwrap();
        assert_eq!(current_email.html, "<p>verify</p>:current");

        // Even while previewing the new-account branch, errors in the existing-account branch fail validation.
        let broken_other_branch = check_template(
            &BranchRenderer,
            EmailTemplateKind::Registration,
            Some("en-US"),
            EmailTemplateKind::Registration
                .preview_context(
                    "en-US",
                    Some(EmailTemplatePreviewScenario::RegistrationNewAccount),
                )
                .as_ref(),
            &page("<p>broken_existing</p>"),
        )
        .expect_err("secondary branch should fail validation");
        assert_eq!(broken_other_branch.part, "html");
    }
}
