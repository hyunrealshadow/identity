//! Localized email templates. Like other localized text, each kind of message
//! has default content, used when no translation fits the reader, and
//! optional translations keyed by language tag. Every kind ships a built-in
//! template; an operator may replace it with their own. Templates use Tera
//! syntax and are rendered by an [`EmailTemplateRenderer`].

use std::collections::BTreeMap;

use identity_domain::authorization::metadata::{MAX_LOCALIZED_ENTRIES, canonicalize_locale};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub const MAX_SUBJECT_LENGTH: usize = 500;
pub const MAX_BODY_LENGTH: usize = 100_000;
/// Translations one template may carry, as for other localized text.
pub const MAX_TEMPLATE_TRANSLATIONS: usize = MAX_LOCALIZED_ENTRIES;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EmailTemplateStructureError {
    #[error("too many template translations")]
    TooManyTranslations,
    #[error("email template is too long")]
    ContentTooLong,
    #[error("invalid email template locale `{locale}`")]
    InvalidLocale { locale: String },
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    strum::EnumIter,
)]
#[serde(rename_all = "snake_case")]
pub enum EmailTemplateKind {
    /// The one-time code and sign-in link of email sign-in.
    SignInCode,
    /// The link that verifies an account's email address, or the new
    /// address that replaces it.
    EmailVerification,
    /// The link that replaces a forgotten password from the sign-in flow.
    PasswordReset,
    /// The link with which an invited user sets their first password.
    UserInvitation,
    /// The link that continues creating an account from the sign-in flow, or
    /// a notice that the address already has an account.
    Registration,
    /// A notice that the account's password or authenticators changed, or
    /// that a recovery code was used.
    SecurityNotification,
}

/// Sample branch rendered when previewing or test-sending a template that has
/// conditional variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailTemplatePreviewScenario {
    SignInCodeWithApplication,
    SignInCodeWithoutApplication,
    EmailVerificationChangeAddress,
    EmailVerificationCurrentAddress,
    RegistrationNewAccount,
    RegistrationExistingAccount,
    SecurityNotificationPasswordChanged,
    SecurityNotificationAuthenticatorAdded,
    SecurityNotificationAuthenticatorRemoved,
    SecurityNotificationRecoveryCodeUsed,
    SecurityNotificationRecoveryCodesRegenerated,
}

impl EmailTemplatePreviewScenario {
    /// The template kind this scenario applies to.
    #[must_use]
    pub const fn kind(self) -> EmailTemplateKind {
        match self {
            Self::SignInCodeWithApplication | Self::SignInCodeWithoutApplication => {
                EmailTemplateKind::SignInCode
            }
            Self::EmailVerificationChangeAddress | Self::EmailVerificationCurrentAddress => {
                EmailTemplateKind::EmailVerification
            }
            Self::RegistrationNewAccount | Self::RegistrationExistingAccount => {
                EmailTemplateKind::Registration
            }
            Self::SecurityNotificationPasswordChanged
            | Self::SecurityNotificationAuthenticatorAdded
            | Self::SecurityNotificationAuthenticatorRemoved
            | Self::SecurityNotificationRecoveryCodeUsed
            | Self::SecurityNotificationRecoveryCodesRegenerated => {
                EmailTemplateKind::SecurityNotification
            }
        }
    }
}

impl EmailTemplateKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignInCode => "sign_in_code",
            Self::EmailVerification => "email_verification",
            Self::PasswordReset => "password_reset",
            Self::UserInvitation => "user_invitation",
            Self::Registration => "registration",
            Self::SecurityNotification => "security_notification",
        }
    }

    /// Variables the template receives, as dotted paths.
    #[must_use]
    pub const fn variables(self) -> &'static [&'static str] {
        match self {
            Self::SignInCode => &[
                "code",
                "link",
                "expires_in_minutes",
                "user.name",
                "user.email",
                "application.name",
                "locale",
            ],
            Self::EmailVerification => &[
                "link",
                "email",
                "changes_email",
                "expires_in_hours",
                "user.name",
                "user.email",
                "locale",
            ],
            Self::PasswordReset => &[
                "link",
                "expires_in_minutes",
                "user.name",
                "user.email",
                "locale",
            ],
            Self::UserInvitation => &[
                "link",
                "expires_in_days",
                "user.name",
                "user.email",
                "locale",
            ],
            Self::Registration => &[
                "link",
                "email",
                "account_exists",
                "expires_in_minutes",
                "locale",
            ],
            Self::SecurityNotification => &[
                "event",
                "method",
                "occurred_at",
                "account_link",
                "user.name",
                "user.email",
                "locale",
            ],
        }
    }

    /// Sample scenarios available when previewing or test-sending this
    /// template. Kinds without conditional variants return an empty slice.
    #[must_use]
    pub const fn preview_scenarios(self) -> &'static [EmailTemplatePreviewScenario] {
        match self {
            Self::SignInCode => &[
                EmailTemplatePreviewScenario::SignInCodeWithApplication,
                EmailTemplatePreviewScenario::SignInCodeWithoutApplication,
            ],
            Self::EmailVerification => &[
                EmailTemplatePreviewScenario::EmailVerificationChangeAddress,
                EmailTemplatePreviewScenario::EmailVerificationCurrentAddress,
            ],
            Self::Registration => &[
                EmailTemplatePreviewScenario::RegistrationNewAccount,
                EmailTemplatePreviewScenario::RegistrationExistingAccount,
            ],
            Self::SecurityNotification => &[
                EmailTemplatePreviewScenario::SecurityNotificationPasswordChanged,
                EmailTemplatePreviewScenario::SecurityNotificationAuthenticatorAdded,
                EmailTemplatePreviewScenario::SecurityNotificationAuthenticatorRemoved,
                EmailTemplatePreviewScenario::SecurityNotificationRecoveryCodeUsed,
                EmailTemplatePreviewScenario::SecurityNotificationRecoveryCodesRegenerated,
            ],
            Self::PasswordReset | Self::UserInvitation => &[],
        }
    }

    /// Representative values for previews and for validating a template
    /// before it is saved. `locale` is the language being previewed.
    #[must_use]
    pub fn sample_context(self, locale: &str) -> Value {
        let chinese = locale.split('-').next() == Some("zh");
        match self {
            Self::SignInCode => json!({
                "code": "246810",
                "link": "https://login.example.com/login/email?login_id=example&token=example",
                "expires_in_minutes": 10,
                "user": {
                    "name": if chinese { "张三" } else { "Alex Doe" },
                    "email": "alex@example.com",
                },
                "application": { "name": "Example App" },
                "locale": locale,
            }),
            Self::EmailVerification => json!({
                "link": "https://login.example.com/verify-email?token=example",
                "email": "alex.new@example.com",
                "changes_email": true,
                "expires_in_hours": 24,
                "user": {
                    "name": if chinese { "张三" } else { "Alex Doe" },
                    "email": "alex@example.com",
                },
                "locale": locale,
            }),
            Self::PasswordReset => json!({
                "link": "https://login.example.com/login/reset-password?login_id=example&token=example",
                "expires_in_minutes": 15,
                "user": {
                    "name": if chinese { "张三" } else { "Alex Doe" },
                    "email": "alex@example.com",
                },
                "locale": locale,
            }),
            Self::UserInvitation => json!({
                "link": "https://login.example.com/invitation?token=example",
                "expires_in_days": 7,
                "user": {
                    "name": if chinese { "zhangsan" } else { "alex" },
                    "email": "alex@example.com",
                },
                "locale": locale,
            }),
            Self::Registration => json!({
                "link": "https://login.example.com/login/register?login_id=example&token=example",
                "email": "alex@example.com",
                "account_exists": false,
                "expires_in_minutes": 15,
                "locale": locale,
            }),
            Self::SecurityNotification => json!({
                "event": "authenticator_added",
                "method": "passkey",
                "occurred_at": if chinese {
                    "2026-03-01 09:30 (Asia/Shanghai)"
                } else {
                    "2026-03-01 09:30 (America/New_York)"
                },
                "account_link": "https://login.example.com/account/security",
                "user": {
                    "name": if chinese { "张三" } else { "Alex Doe" },
                    "email": "alex@example.com",
                },
                "locale": locale,
            }),
        }
    }

    /// Sample context for `scenario`, or `sample_context` when `scenario` is
    /// omitted. Returns `None` if `scenario` belongs to a different kind.
    #[must_use]
    pub fn preview_context(
        self,
        locale: &str,
        scenario: Option<EmailTemplatePreviewScenario>,
    ) -> Option<Value> {
        let Some(scenario) = scenario else {
            return Some(self.sample_context(locale));
        };
        if scenario.kind() != self {
            return None;
        }
        let mut context = self.sample_context(locale);
        match scenario {
            EmailTemplatePreviewScenario::SignInCodeWithApplication
            | EmailTemplatePreviewScenario::EmailVerificationChangeAddress
            | EmailTemplatePreviewScenario::RegistrationNewAccount
            | EmailTemplatePreviewScenario::SecurityNotificationAuthenticatorAdded => {}
            EmailTemplatePreviewScenario::SignInCodeWithoutApplication => {
                if let Some(obj) = context.as_object_mut() {
                    obj.insert("application".to_owned(), Value::Null);
                }
            }
            EmailTemplatePreviewScenario::EmailVerificationCurrentAddress => {
                if let Some(obj) = context.as_object_mut() {
                    obj.insert("changes_email".to_owned(), Value::Bool(false));
                    obj.insert(
                        "email".to_owned(),
                        Value::String("alex@example.com".to_owned()),
                    );
                }
            }
            EmailTemplatePreviewScenario::RegistrationExistingAccount => {
                if let Some(obj) = context.as_object_mut() {
                    obj.insert("account_exists".to_owned(), Value::Bool(true));
                    obj.insert("link".to_owned(), Value::Null);
                }
            }
            EmailTemplatePreviewScenario::SecurityNotificationPasswordChanged
            | EmailTemplatePreviewScenario::SecurityNotificationAuthenticatorRemoved
            | EmailTemplatePreviewScenario::SecurityNotificationRecoveryCodeUsed
            | EmailTemplatePreviewScenario::SecurityNotificationRecoveryCodesRegenerated => {
                let (event, method) = match scenario {
                    EmailTemplatePreviewScenario::SecurityNotificationPasswordChanged => {
                        ("password_changed", Value::Null)
                    }
                    EmailTemplatePreviewScenario::SecurityNotificationAuthenticatorRemoved => {
                        ("authenticator_removed", Value::from("otp"))
                    }
                    EmailTemplatePreviewScenario::SecurityNotificationRecoveryCodeUsed => {
                        ("recovery_code_used", Value::Null)
                    }
                    _ => ("recovery_codes_regenerated", Value::Null),
                };
                if let Some(obj) = context.as_object_mut() {
                    obj.insert("event".to_owned(), Value::from(event));
                    obj.insert("method".to_owned(), method);
                }
            }
        }
        Some(context)
    }

    /// Contexts that saved templates must survive, including runtime cases
    /// where optional values (`application`, or `link` on an existing account)
    /// are null.
    #[must_use]
    pub fn validation_contexts(self, locale: &str) -> Vec<Value> {
        let scenarios = self.preview_scenarios();
        if scenarios.is_empty() {
            return vec![self.sample_context(locale)];
        }
        let mut contexts: Vec<Value> = scenarios
            .iter()
            .filter_map(|scenario| self.preview_context(locale, Some(*scenario)))
            .collect();
        if self == Self::SecurityNotification {
            // Sent without a link while the Login address is not configured.
            let mut unlinked = self.sample_context(locale);
            if let Some(obj) = unlinked.as_object_mut() {
                obj.insert("account_link".to_owned(), Value::Null);
            }
            contexts.push(unlinked);
        }
        contexts
    }
}

/// One language of a template, as Tera source. The plain-text alternative
/// of a message is derived from its HTML body when it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTemplateContent {
    pub subject: String,
    pub html: String,
}

impl EmailTemplateContent {
    pub fn validate_bounds(&self) -> Result<(), (&'static str, usize)> {
        if self.subject.chars().count() > MAX_SUBJECT_LENGTH {
            return Err(("subject", MAX_SUBJECT_LENGTH));
        }
        if self.html.chars().count() > MAX_BODY_LENGTH {
            return Err(("html", MAX_BODY_LENGTH));
        }
        Ok(())
    }
}

/// One template: default content and its translations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTemplate {
    pub default: EmailTemplateContent,
    /// Canonical language tag → content.
    #[serde(default)]
    pub translations: BTreeMap<String, EmailTemplateContent>,
}

impl EmailTemplate {
    pub fn validate_structure(&self) -> Result<(), EmailTemplateStructureError> {
        if self.translations.len() > MAX_TEMPLATE_TRANSLATIONS {
            return Err(EmailTemplateStructureError::TooManyTranslations);
        }
        self.default
            .validate_bounds()
            .map_err(|_| EmailTemplateStructureError::ContentTooLong)?;
        for (locale, content) in &self.translations {
            if canonicalize_locale(locale).as_deref() != Ok(locale.as_str()) {
                return Err(EmailTemplateStructureError::InvalidLocale {
                    locale: locale.clone(),
                });
            }
            content
                .validate_bounds()
                .map_err(|_| EmailTemplateStructureError::ContentTooLong)?;
        }
        Ok(())
    }

    /// The content for a reader who prefers `candidates`, most preferred
    /// first, and the language tag of the translation used. Each candidate is
    /// matched exactly, then by its language; the default content is used
    /// when none matches.
    #[must_use]
    pub fn localize<'a, 'c>(
        &'a self,
        candidates: impl IntoIterator<Item = &'c str>,
    ) -> (&'a EmailTemplateContent, Option<&'a str>) {
        let candidates: Vec<String> = candidates
            .into_iter()
            .filter_map(|candidate| canonicalize_locale(candidate).ok())
            .collect();
        let found = candidates
            .iter()
            .find_map(|candidate| self.translations.get_key_value(candidate))
            .or_else(|| {
                candidates.iter().find_map(|candidate| {
                    let language = candidate.split('-').next()?;
                    self.translations
                        .iter()
                        .find(|(tag, _)| tag.split('-').next() == Some(language))
                })
            });
        match found {
            Some((tag, content)) => (content, Some(tag.as_str())),
            None => (&self.default, None),
        }
    }
}

/// Operator templates by kind. A kind that is absent uses its built-in
/// template.
pub type EmailTemplates = BTreeMap<EmailTemplateKind, EmailTemplate>;

fn content(subject: &str, html: &str) -> EmailTemplateContent {
    EmailTemplateContent {
        subject: subject.trim_end().to_owned(),
        html: html.to_owned(),
    }
}

/// The template shipped for `kind`.
#[must_use]
pub fn built_in_template(kind: EmailTemplateKind) -> EmailTemplate {
    match kind {
        EmailTemplateKind::SignInCode => EmailTemplate {
            default: content(
                include_str!("templates/sign_in_code/en-US/subject.txt"),
                include_str!("templates/sign_in_code/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/sign_in_code/zh-CN/subject.txt"),
                    include_str!("templates/sign_in_code/zh-CN/body.html"),
                ),
            )]),
        },
        EmailTemplateKind::EmailVerification => EmailTemplate {
            default: content(
                include_str!("templates/email_verification/en-US/subject.txt"),
                include_str!("templates/email_verification/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/email_verification/zh-CN/subject.txt"),
                    include_str!("templates/email_verification/zh-CN/body.html"),
                ),
            )]),
        },
        EmailTemplateKind::PasswordReset => EmailTemplate {
            default: content(
                include_str!("templates/password_reset/en-US/subject.txt"),
                include_str!("templates/password_reset/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/password_reset/zh-CN/subject.txt"),
                    include_str!("templates/password_reset/zh-CN/body.html"),
                ),
            )]),
        },
        EmailTemplateKind::UserInvitation => EmailTemplate {
            default: content(
                include_str!("templates/user_invitation/en-US/subject.txt"),
                include_str!("templates/user_invitation/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/user_invitation/zh-CN/subject.txt"),
                    include_str!("templates/user_invitation/zh-CN/body.html"),
                ),
            )]),
        },
        EmailTemplateKind::Registration => EmailTemplate {
            default: content(
                include_str!("templates/registration/en-US/subject.txt"),
                include_str!("templates/registration/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/registration/zh-CN/subject.txt"),
                    include_str!("templates/registration/zh-CN/body.html"),
                ),
            )]),
        },
        EmailTemplateKind::SecurityNotification => EmailTemplate {
            default: content(
                include_str!("templates/security_notification/en-US/subject.txt"),
                include_str!("templates/security_notification/en-US/body.html"),
            ),
            translations: BTreeMap::from([(
                "zh-CN".to_owned(),
                content(
                    include_str!("templates/security_notification/zh-CN/subject.txt"),
                    include_str!("templates/security_notification/zh-CN/body.html"),
                ),
            )]),
        },
    }
}

/// The template sent for `kind`, and whether an operator replaced it.
#[must_use]
pub fn effective_template(
    templates: &EmailTemplates,
    kind: EmailTemplateKind,
) -> (EmailTemplate, bool) {
    templates.get(&kind).map_or_else(
        || (built_in_template(kind), false),
        |template| (template.clone(), true),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmail {
    pub subject: String,
    pub html: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailTemplatePart {
    Subject,
    Html,
}

impl EmailTemplatePart {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::Html => "html",
        }
    }
}

/// A template that does not parse or render. `detail` is the template
/// engine's explanation, including the position of the problem.
#[derive(Debug, Clone, Error)]
#[error("email template {} failed to render: {detail}", part.as_str())]
pub struct EmailTemplateRenderError {
    pub part: EmailTemplatePart,
    pub detail: String,
}

pub trait EmailTemplateRenderer: Send + Sync {
    /// Render every part with `context`. The HTML body escapes values; the
    /// subject does not, and keeps a single line.
    fn render(
        &self,
        content: &EmailTemplateContent,
        context: &Value,
    ) -> Result<RenderedEmail, EmailTemplateRenderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template() -> EmailTemplate {
        let text = |value: &str| content(value, value);
        EmailTemplate {
            default: text("default"),
            translations: BTreeMap::from([
                ("zh-CN".to_owned(), text("zh-CN")),
                ("pt-BR".to_owned(), text("pt-BR")),
            ]),
        }
    }

    #[test]
    fn a_reader_gets_the_closest_translation_or_the_default() {
        let template = template();
        let subject = |candidates: &[&str]| {
            let (content, tag) = template.localize(candidates.iter().copied());
            (content.subject.clone(), tag.map(str::to_owned))
        };
        assert_eq!(subject(&["zh_cn"]), ("zh-CN".into(), Some("zh-CN".into())));
        // Exact tags win over an earlier candidate's language.
        assert_eq!(
            subject(&["zh-TW", "pt-BR"]),
            ("pt-BR".into(), Some("pt-BR".into()))
        );
        assert_eq!(subject(&["zh-TW"]), ("zh-CN".into(), Some("zh-CN".into())));
        assert_eq!(subject(&["pt-PT"]), ("pt-BR".into(), Some("pt-BR".into())));
        assert_eq!(subject(&["de-DE", "not a tag"]), ("default".into(), None));
        assert_eq!(subject(&[]), ("default".into(), None));
    }

    #[test]
    fn an_operator_template_replaces_the_built_in_one() {
        let kind = EmailTemplateKind::SignInCode;
        let (built_in, customized) = effective_template(&EmailTemplates::new(), kind);
        assert!(!customized);
        assert!(built_in.translations.contains_key("zh-CN"));

        let templates = EmailTemplates::from([(kind, template())]);
        assert_eq!(effective_template(&templates, kind), (template(), true));
    }
}
