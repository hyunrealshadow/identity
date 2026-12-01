//! Emails sent for one login: sign-in codes, password reset links and
//! registration links.
//!
//! The send admission (resend interval, send limit, and verifier state) is
//! kept on the login's outbound authentication challenge, so it behaves the
//! same whether or not an account matched. Each flow decides who receives an
//! email and what proves it was received; composing, admission and the
//! verifier's lifetime are shared here.

use std::sync::Arc;

use identity_domain::{
    auth::{
        LoginStatus,
        challenge::{
            AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod,
            ChallengePurpose, DeliveryChallengeAdmission, DeliveryChallengeContext,
            DeliveryChallengeRequest, DeliveryChallengeState,
        },
        model::Login,
    },
    email::OutboundEmail,
    user::User,
};
use jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::warn;
use uuid::Uuid;

use super::LoginService;
use crate::{
    authentication::challenge::ChallengeRepository,
    data_protection::DataProtector,
    email::{
        EmailRecipient, EmailTemplateKind, EmailTemplateRenderError, EmailTemplateRenderer,
        render_templated_email,
    },
    error::{AppError, codes::auth},
    observability::{BusinessEvent, EventValue},
};

/// What emails sent for a login need besides the login repositories.
#[derive(Clone)]
pub struct LoginEmailDependencies {
    pub challenges: Arc<dyn ChallengeRepository>,
    pub renderer: Arc<dyn EmailTemplateRenderer>,
    pub protector: Arc<dyn DataProtector>,
}

/// The outcome of a send, identical whether or not an account matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginEmailSent {
    pub expires_at: Timestamp,
    pub resend_available_at: Timestamp,
}

/// One kind of email a login may ask for.
pub(super) struct LoginEmailKind {
    pub purpose: ChallengePurpose,
    pub template: EmailTemplateKind,
    /// Status the login must still have when the send is admitted.
    pub login_status: LoginStatus,
    /// Error answered when the email cannot be composed.
    pub delivery_failed: fn(EmailTemplateRenderError) -> AppError,
    /// Error answered when another email is not admitted for that many seconds.
    pub resend_too_soon: fn(i64) -> AppError,
}

/// What one send carries besides its message.
pub(super) struct LoginEmailDraft<'a> {
    pub login: &'a Login,
    /// How long what the message carries stays valid.
    pub lifetime: SignedDuration,
    /// `None` while the login conceals that no account matched: the send is
    /// admitted alike and no email goes out.
    pub recipient: Option<LoginEmailRecipient<'a>>,
    /// State proving the email was received. Never sent to a browser or
    /// written to logs.
    pub verifier: Option<Value>,
    /// Answer a composition failure like a send, so the answer does not
    /// depend on whether an email goes out.
    pub conceal_failure: bool,
}

pub(super) struct LoginEmailRecipient<'a> {
    pub address: &'a str,
    pub name: Option<&'a str>,
    /// Address the account must still have when the send is admitted.
    pub account_email: Option<&'a str>,
    /// Locales of the recipient, most preferred first.
    pub locales: Vec<&'a str>,
}

impl<'a> LoginEmailRecipient<'a> {
    /// An account's address. Its own locale preference comes before the
    /// locales the browser asked for.
    pub(super) fn account(user: &'a User, locales: &'a [String]) -> Self {
        Self {
            address: &user.email,
            name: Some(&user.name),
            account_email: Some(&user.email_normalized),
            locales: user
                .locale
                .as_deref()
                .into_iter()
                .chain(locales.iter().map(String::as_str))
                .collect(),
        }
    }
}

pub(super) fn duration(value: std::time::Duration, fallback: SignedDuration) -> SignedDuration {
    SignedDuration::try_from(value).unwrap_or(fallback)
}

/// Context of a challenge emailed to the account of one login.
pub(super) fn challenge_context(
    purpose: ChallengePurpose,
    user_oid: Uuid,
    login_oid: Uuid,
) -> ChallengeContext {
    ChallengeContext {
        user_oid,
        binding: ChallengeBinding::Login(login_oid),
        method: ChallengeMethod::EmailOtp,
        purpose,
    }
}

/// The verifier of a challenge whose email can still be used.
pub(super) fn live_verifier<V: DeserializeOwned>(challenge: &AuthenticationChallenge) -> Option<V> {
    let now = Timestamp::now();
    if challenge.expires_at <= now {
        return None;
    }
    let state = serde_json::from_value::<DeliveryChallengeState>(challenge.state.clone()).ok()?;
    if state.code_expires_at <= now {
        return None;
    }
    serde_json::from_value(state.verifier?).ok()
}

impl LoginService {
    /// When another email of `purpose` may be requested for `login`, if one
    /// was sent.
    pub(super) async fn login_email_resend_available_at(
        &self,
        login: &Login,
        purpose: ChallengePurpose,
    ) -> Result<Option<Timestamp>, AppError> {
        let Some(dependencies) = self.email.as_ref() else {
            return Ok(None);
        };
        let status = dependencies
            .challenges
            .delivery_status(
                ChallengeBinding::Login(login.oid),
                ChallengeMethod::EmailOtp,
                purpose,
            )
            .await?;
        let resend_interval = duration(
            self.settings.email.policy.current().resend_interval(),
            SignedDuration::from_secs(60),
        );
        Ok(status.map(|status| status.sent_at + resend_interval))
    }

    /// Compose and queue one email together with the challenge it carries.
    /// `context` receives the validity in minutes and the locale the message
    /// is written in.
    pub(super) async fn deliver_login_email(
        &self,
        dependencies: &LoginEmailDependencies,
        kind: &LoginEmailKind,
        draft: LoginEmailDraft<'_>,
        context: impl FnOnce(i64, &str) -> Value + Send,
    ) -> Result<LoginEmailSent, AppError> {
        let now = Timestamp::now();
        let expires_at = now + draft.lifetime;
        let (email, render_failed) = match &draft.recipient {
            Some(recipient) => {
                match self.compose(dependencies, kind, &draft, recipient, expires_at, context) {
                    Ok(email) => (Some(email), false),
                    Err(error) if draft.conceal_failure => {
                        warn!(error = %error, template = ?kind.template, "login email could not be composed");
                        (None, true)
                    }
                    Err(error) => return Err((kind.delivery_failed)(error)),
                }
            }
            None => (None, false),
        };
        let admission = dependencies
            .challenges
            .admit_delivery(
                DeliveryChallengeContext {
                    user_oid: draft.login.user_oid,
                    binding: ChallengeBinding::Login(draft.login.oid),
                    method: ChallengeMethod::EmailOtp,
                    purpose: kind.purpose,
                },
                DeliveryChallengeRequest {
                    now,
                    policy: self.settings.email.policy.current().login_delivery_policy(),
                    code_expires_at: expires_at,
                    required_login_status: Some(kind.login_status),
                    verifier: draft.verifier.filter(|_| !render_failed),
                    preserve_verifier: render_failed,
                    expected_email_normalized: draft
                        .recipient
                        .and_then(|recipient| recipient.account_email)
                        .map(str::to_owned),
                },
                email,
            )
            .await?;
        match admission {
            DeliveryChallengeAdmission::Admitted {
                resend_available_at,
                ..
            } => Ok(LoginEmailSent {
                expires_at,
                resend_available_at,
            }),
            DeliveryChallengeAdmission::TooSoon { available_at } => Err((kind.resend_too_soon)(
                (available_at - now).as_secs().max(1),
            )),
            DeliveryChallengeAdmission::LimitReached => Err(auth::error::TooManyAttempts.into()),
            DeliveryChallengeAdmission::InvalidState => Err(auth::error::InvalidLoginState.into()),
        }
    }

    fn compose(
        &self,
        dependencies: &LoginEmailDependencies,
        kind: &LoginEmailKind,
        draft: &LoginEmailDraft<'_>,
        recipient: &LoginEmailRecipient<'_>,
        expires_at: Timestamp,
        context: impl FnOnce(i64, &str) -> Value,
    ) -> Result<OutboundEmail, EmailTemplateRenderError> {
        let templates = self.settings.email.templates.current();
        let minutes = draft.lifetime.as_mins();
        render_templated_email(
            dependencies.renderer.as_ref(),
            &templates.0,
            kind.template,
            EmailRecipient {
                address: recipient.address,
                name: recipient.name,
                locales: &recipient.locales,
            },
            expires_at,
            |locale| context(minutes, locale),
        )
    }

    /// Emit whether a login email was accepted.
    pub(super) fn record_login_email(
        &self,
        event: &'static str,
        result: &Result<LoginEmailSent, AppError>,
    ) {
        let event = BusinessEvent::business(event);
        self.events.emit(match result {
            Ok(_) => event.outcome("accepted"),
            Err(error) => event
                .outcome("rejected")
                .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
        });
    }
}
