//! Email delivery, policy and template management.
//!
//! Delivery and policy are one versioned group each; every template kind is
//! another, holding every locale of that kind. Secrets are never returned by
//! management views and are redacted in the audit log; leaving a secret out of
//! an update keeps the stored one while the method stays the same.

mod delivery;
mod template;
mod view;

use std::{borrow::Cow, sync::Arc};

use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField},
    authorization::ManagementScope,
};
use uuid::Uuid;
use validator::ValidateEmail;

pub use self::{
    delivery::{
        EmailAuthenticationInput, UpdateEmailDeliveryCommand, email_delivery_audit_values,
        email_delivery_secrets_changed,
    },
    template::{
        EmailTemplateDraft, SendTestEmailCommand, SendTestEmailTemplate,
        UpdateEmailTemplateCommand, email_template_audit_values,
    },
    view::{
        EmailAuthenticationMethod, EmailAuthenticationView, EmailDeliveryView, EmailSettingsView,
        EmailTemplateView,
    },
};
use self::{
    delivery::{
        MAX_HOST_LENGTH, check_length, invalid, optional, prepare_authentication, required,
        seal_entered, trimmed,
    },
    template::{canonical_locale, check_draft, check_template, prepare_test_message},
};
use super::settings::{
    EmailDeliverySettings, EmailPolicySettings, EmailTemplatesSettings, SMTP_AUTHENTICATION_KEY,
    SMTP_PORT_RANGE,
};
use crate::{
    audit::audit_value_from_json,
    authorization::ManagementAuthority,
    email::{
        EmailDelivery, EmailDeliverySource, EmailSender, EmailTemplate, EmailTemplateContent,
        EmailTemplateKind, EmailTemplatePreviewScenario, EmailTemplateRenderer, RenderedEmail,
    },
    error::{
        AppError,
        codes::{common, instance},
    },
    observability::{BusinessEvent, EventValue},
    secret::SecretSealer,
    setting::{
        SettingChanges, SettingGroup, SettingSection, SettingsEditor, SettingsSnapshot,
        management::UpdateSettingsCommand,
    },
};

/// How email is delivered.
#[derive(Debug, Clone, Copy)]
pub struct EmailDeliveryGroup;

impl SettingGroup for EmailDeliveryGroup {
    type Value = EmailDeliverySettings;

    fn name(self) -> Cow<'static, str> {
        "email".into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingEmailUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::EmailSettingsWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        snapshot.section()
    }

    /// Redacts the secrets and records only that one changed.
    fn audit_changes(self, before: &Self::Value, after: &Self::Value) -> AuditChanges {
        let mut changes = AuditChanges::new();
        changes.diff(
            AuditField::Settings,
            &audit_value_from_json(email_delivery_audit_values(before)),
            &audit_value_from_json(email_delivery_audit_values(after)),
        );
        if email_delivery_secrets_changed(before, after) {
            changes.secret(AuditField::Password);
        }
        changes
    }
}

/// Lifetimes, resend cadence, and send limits of system emails.
#[derive(Debug, Clone, Copy)]
pub struct EmailPolicyGroup;

impl SettingGroup for EmailPolicyGroup {
    type Value = EmailPolicySettings;

    fn name(self) -> Cow<'static, str> {
        "email_policy".into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingEmailPolicyUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::EmailSettingsWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        snapshot.section()
    }
}

/// Every locale of one email template.
#[derive(Debug, Clone, Copy)]
pub struct EmailTemplateGroup(pub EmailTemplateKind);

impl SettingGroup for EmailTemplateGroup {
    type Value = Option<EmailTemplate>;

    fn name(self) -> Cow<'static, str> {
        format!("email_template.{}", self.0.as_str()).into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingEmailTemplateUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::EmailTemplatesWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        snapshot
            .section::<EmailTemplatesSettings>()
            .0
            .remove(&self.0)
    }

    /// Records digests of the bodies rather than the bodies.
    fn audit_changes(self, before: &Self::Value, after: &Self::Value) -> AuditChanges {
        let mut changes = AuditChanges::new();
        changes.diff(
            AuditField::Settings,
            &audit_value_from_json(email_template_audit_values(before.as_ref())),
            &audit_value_from_json(email_template_audit_values(after.as_ref())),
        );
        changes
    }
}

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

/// Reads and edits the email settings and sends test email.
pub struct EmailSettingsService {
    editor: SettingsEditor,
    dependencies: EmailManagementDependencies,
}

impl EmailSettingsService {
    #[must_use]
    pub fn new(editor: SettingsEditor, dependencies: EmailManagementDependencies) -> Self {
        Self {
            editor,
            dependencies,
        }
    }

    #[tracing::instrument(skip_all, name = "setting.email.read")]
    pub async fn read(&self) -> Result<EmailSettingsView, AppError> {
        Ok(EmailSettingsView::from(&self.editor.load().await?))
    }

    #[tracing::instrument(skip_all, name = "setting.email.update")]
    pub async fn update_delivery(
        &self,
        authority: &ManagementAuthority,
        command: UpdateEmailDeliveryCommand,
    ) -> Result<EmailSettingsView, AppError> {
        let sealer = Arc::clone(&self.dependencies.sealer);
        let expected_version = command.expected_version;
        let client_mutation_id = command.client_mutation_id.clone();
        let prepare = move || {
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
            let authentication = prepare_authentication(command.authentication)?;
            let port = u16::try_from(command.port).unwrap_or(587);
            Ok(move |current: &SettingsSnapshot| {
                let stored = &current.section::<EmailDeliverySettings>().authentication;
                let owner_oid = current
                    .row_oid(SMTP_AUTHENTICATION_KEY)
                    .unwrap_or_else(Uuid::new_v4);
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
            })
        };
        let snapshot = self
            .editor
            .update(
                authority,
                EmailDeliveryGroup,
                expected_version,
                client_mutation_id.as_deref(),
                prepare,
            )
            .await?;
        Ok(EmailSettingsView::from(&snapshot))
    }

    #[tracing::instrument(skip_all, name = "setting.email_policy.update")]
    pub async fn update_policy(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<EmailPolicySettings>,
    ) -> Result<EmailSettingsView, AppError> {
        let next = command.settings;
        let snapshot =
            self.editor
                .update(
                    authority,
                    EmailPolicyGroup,
                    command.expected_version,
                    command.client_mutation_id.as_deref(),
                    move || {
                        next.validate()?;
                        Ok(move |_: &SettingsSnapshot| {
                            Ok(SettingChanges::default().set_section(&next)?)
                        })
                    },
                )
                .await?;
        Ok(EmailSettingsView::from(&snapshot))
    }

    #[tracing::instrument(skip_all, name = "setting.email_template.update", fields(email.template = command.kind.as_str()))]
    pub async fn update_template(
        &self,
        authority: &ManagementAuthority,
        command: UpdateEmailTemplateCommand,
    ) -> Result<EmailSettingsView, AppError> {
        let kind = command.kind;
        let draft = command.template;
        let renderer = self.dependencies.renderer.as_ref();
        let snapshot = self
            .editor
            .update(
                authority,
                EmailTemplateGroup(kind),
                command.expected_version,
                command.client_mutation_id.as_deref(),
                move || {
                    let template = draft
                        .map(|draft| check_draft(renderer, kind, draft))
                        .transpose()?;
                    Ok(move |current: &SettingsSnapshot| {
                        let EmailTemplatesSettings(mut templates) = current.section();
                        match template {
                            Some(template) => templates.insert(kind, template),
                            None => templates.remove(&kind),
                        };
                        Ok(SettingChanges::default()
                            .set_section(&EmailTemplatesSettings(templates))?)
                    })
                },
            )
            .await?;
        Ok(EmailSettingsView::from(&snapshot))
    }

    /// Render one language of a draft template with sample values, without
    /// saving it. `locale` is the language previewed; `None` previews the
    /// default content.
    #[tracing::instrument(skip_all, name = "setting.email_template.preview", fields(email.template = kind.as_str()))]
    pub fn preview_template(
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
        let renderer = &self.dependencies.renderer;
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
    pub async fn send_test(&self, command: SendTestEmailCommand) -> Result<(), AppError> {
        let template_kind = command.template.as_ref().map(|template| template.kind);
        let result = async {
            let dependencies = &self.dependencies;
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
        self.editor.events().emit(event);
        result
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use identity_domain::secret::SecretRef;

    use super::*;
    use crate::{
        email::{
            EmailDeliveryError, EmailMessage, EmailTemplateRenderError,
            settings::SmtpAuthentication,
        },
        secret::testing::test_sealer,
        setting::test_support::{StubSettingRepository, authority},
    };

    /// Fails the test if an update renders or sends anything.
    struct Unused;

    impl EmailTemplateRenderer for Unused {
        fn render(
            &self,
            _: &EmailTemplateContent,
            _: &serde_json::Value,
        ) -> Result<RenderedEmail, EmailTemplateRenderError> {
            unreachable!("nothing is rendered")
        }
    }

    #[async_trait]
    impl EmailSender for Unused {
        async fn send(
            &self,
            _: &EmailDeliverySettings<String>,
            _: EmailMessage,
        ) -> Result<(), EmailDeliveryError> {
            unreachable!("nothing is sent")
        }
    }

    #[async_trait]
    impl EmailDeliverySource for Unused {
        fn current(&self) -> Arc<EmailDelivery> {
            unreachable!("delivery is not read")
        }

        async fn reload(&self) -> Result<Arc<EmailDelivery>, AppError> {
            unreachable!("delivery is not read")
        }
    }

    fn dependencies() -> EmailManagementDependencies {
        EmailManagementDependencies {
            renderer: Arc::new(Unused),
            sender: Arc::new(Unused),
            delivery: Arc::new(Unused),
            sealer: test_sealer(),
        }
    }

    #[tokio::test]
    async fn update_email_policy_persists_values_rotates_version_and_rejects_out_of_range() {
        let repository = Arc::new(StubSettingRepository::default());
        let expected_version = EmailPolicyGroup.version(&SettingsSnapshot::default());
        let service = EmailSettingsService::new(repository.editor(), dependencies());
        let authority = authority();

        let err = service
            .update_policy(
                &authority,
                UpdateSettingsCommand {
                    settings: EmailPolicySettings {
                        sign_in_code_lifetime_minutes: 0,
                        ..EmailPolicySettings::default()
                    },
                    expected_version,
                    client_mutation_id: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            crate::error::codes::instance::InstanceErrorCode::SettingOutOfRange as u32
        );
        assert_eq!(
            err.validation().unwrap().fields()[0].field(),
            "sign_in_code_lifetime_minutes"
        );

        let settings = EmailPolicySettings {
            sign_in_code_lifetime_minutes: 20,
            password_reset_lifetime_minutes: 30,
            registration_lifetime_minutes: 45,
            email_verification_lifetime_hours: 48,
            user_invitation_lifetime_days: 14,
            resend_interval_seconds: 90,
            login_max_sends: 8,
            verification_max_sends: 10,
            verification_send_window_hours: 12,
        };
        let updated = service
            .update_policy(
                &authority,
                UpdateSettingsCommand {
                    settings,
                    expected_version,
                    client_mutation_id: Some("email-policy-1".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.policy.settings, settings);
        assert_ne!(updated.policy.version, expected_version);
        let recorded = repository.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], EmailPolicyGroup.name());
    }

    #[test]
    fn email_audit_record_redacts_secrets_and_marks_secret_change() {
        let reference = SecretRef::generate();
        let before = SettingsSnapshot::default();
        let after = before.clone().with_section(&EmailDeliverySettings {
            enabled: true,
            host: "smtp.example.test".to_owned(),
            sender_address: "identity@example.test".to_owned(),
            authentication: SmtpAuthentication::Password {
                username: "mailer".to_owned(),
                password: reference.into(),
            },
            ..EmailDeliverySettings::default()
        });

        let record = EmailDeliveryGroup.audit_record(&before, &after);
        let serialized = format!("{:?}", record.changes);
        assert!(serialized.contains("smtp.example.test"), "{serialized}");
        assert!(serialized.contains("[redacted]"), "{serialized}");
        assert!(
            !serialized.contains(&reference.as_uuid().to_string()),
            "{serialized}"
        );
    }
}
