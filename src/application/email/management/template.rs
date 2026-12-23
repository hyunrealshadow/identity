//! Checking and rendering template drafts.

use std::collections::BTreeMap;

use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    email::{
        EmailMessage, EmailTemplate, EmailTemplateContent, EmailTemplateKind,
        EmailTemplatePreviewScenario, EmailTemplateRenderError, EmailTemplateRenderer,
        RenderedEmail, template::MAX_TEMPLATE_TRANSLATIONS,
    },
    error::{
        AppError,
        codes::{common, instance},
    },
};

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

pub(super) fn prepare_test_message(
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
pub(super) struct TemplateCheck {
    error: AppError,
    part: &'static str,
}

impl TemplateCheck {
    pub(super) fn into_error(self, prefix: &str) -> AppError {
        self.error.with_field(format!("{prefix}{}", self.part))
    }
}

pub(super) fn canonical_locale(locale: &str, field: &str) -> Result<String, AppError> {
    identity_domain::authorization::metadata::canonicalize_locale(locale).map_err(|_| {
        instance::error::UnsupportedEmailLocale::new(locale).with_field(field.to_owned())
    })
}

/// Validate every language of a draft and key its translations by canonical
/// language tag. Field paths follow the input: `default.subject`,
/// `translations.<index>.content.html`.
pub(super) fn check_draft(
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

pub(super) fn check_template(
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

pub(super) fn test_message(recipient: String, locale: &str) -> EmailMessage {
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
