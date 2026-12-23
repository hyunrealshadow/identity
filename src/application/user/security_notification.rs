//! Security notices emailed to an account's verified address when its
//! password or authenticators change or a recovery code is used, as NIST SP
//! 800-63B §4.1.2.1, §4.2 and §4.6 require of authenticator binding, account
//! recovery and authenticator removal.
//!
//! A notice is queued once the change has committed. It never decides the
//! change: if the account cannot be read or the message cannot be composed
//! or queued, the change stands and the failure is logged.

use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::{time_zone::TimeZone, user::repository::UserRepository};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tracing::warn;

use super::{CredentialType, UserOid};
use crate::{
    email::{
        EmailRecipient, EmailTemplateKind, EmailTemplateRenderer, OutboundEmail, login_page_url,
        render_templated_email, settings::EmailRuntimeSettings,
    },
    error::AppError,
    setting::{AppSettings, Setting},
};

/// The Login page where the account reviews its sign-in methods.
const ACCOUNT_SECURITY_ROUTE: &str = "account/security";
/// How long a notice may wait in the queue before it is dropped.
const NOTICE_LIFETIME: SignedDuration = SignedDuration::from_hours(24 * 7);

/// What happened to the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityEvent {
    /// The password was changed or reset.
    PasswordChanged,
    /// A passkey or an authenticator app was bound.
    AuthenticatorAdded(CredentialType),
    /// A passkey or the authenticator app was removed.
    AuthenticatorRemoved(CredentialType),
    /// A recovery code completed a sign-in.
    RecoveryCodeUsed,
    /// A new batch of recovery codes replaced the old one.
    RecoveryCodesRegenerated,
}

impl SecurityEvent {
    const fn name(self) -> &'static str {
        match self {
            Self::PasswordChanged => "password_changed",
            Self::AuthenticatorAdded(_) => "authenticator_added",
            Self::AuthenticatorRemoved(_) => "authenticator_removed",
            Self::RecoveryCodeUsed => "recovery_code_used",
            Self::RecoveryCodesRegenerated => "recovery_codes_regenerated",
        }
    }

    fn method(self) -> Value {
        match self {
            Self::AuthenticatorAdded(method) | Self::AuthenticatorRemoved(method) => {
                Value::from(match method {
                    CredentialType::Passkey => "passkey",
                    _ => "otp",
                })
            }
            _ => Value::Null,
        }
    }
}

/// Queues a composed notice for delivery.
#[async_trait]
pub trait SecurityNotificationOutbox: Send + Sync {
    async fn enqueue(&self, email: &OutboundEmail) -> Result<(), AppError>;
}

/// Composes and queues security notices.
#[derive(Clone)]
pub struct SecurityNotifier {
    pub users: Arc<dyn UserRepository>,
    pub renderer: Arc<dyn EmailTemplateRenderer>,
    pub app: Setting<AppSettings>,
    pub email: EmailRuntimeSettings,
    pub outbox: Arc<dyn SecurityNotificationOutbox>,
}

impl SecurityNotifier {
    /// Tell the account that `event` just happened to it. Skipped while email
    /// delivery is off or the account has no verified address.
    pub async fn notify(&self, user_oid: UserOid, event: SecurityEvent) {
        if let Err(error) = self.try_notify(user_oid, event).await {
            warn!(error = %error, event = event.name(), "security notice could not be queued");
        }
    }

    async fn try_notify(&self, user_oid: UserOid, event: SecurityEvent) -> Result<(), AppError> {
        if !self.email.delivery.current().is_configured() {
            return Ok(());
        }
        let Some(user) = self
            .users
            .find_by_oid(user_oid)
            .await
            .map_err(AppError::internal)?
        else {
            return Ok(());
        };
        if !user.email_verified || user.email.trim().is_empty() {
            return Ok(());
        }
        let now = Timestamp::now();
        let zone = user
            .zoneinfo
            .as_deref()
            .and_then(|name| TimeZone::parse(name).ok())
            .unwrap_or_else(TimeZone::utc);
        let occurred_at = format!(
            "{} ({})",
            now.to_zoned_datetime(zone.rules())
                .strftime("%Y-%m-%d %H:%M"),
            zone.name()
        );
        let account_link = login_page_url(&self.app.current(), ACCOUNT_SECURITY_ROUTE);
        let templates = self.email.templates.current();
        let locales: Vec<&str> = user.locale.as_deref().into_iter().collect();
        let email = render_templated_email(
            self.renderer.as_ref(),
            &templates.0,
            EmailTemplateKind::SecurityNotification,
            EmailRecipient {
                address: &user.email,
                name: Some(&user.name),
                locales: &locales,
            },
            now + NOTICE_LIFETIME,
            |locale| {
                json!({
                    "event": event.name(),
                    "method": event.method(),
                    "occurred_at": occurred_at,
                    "account_link": account_link,
                    "user": { "name": user.name, "email": user.email },
                    "locale": locale,
                })
            },
        )
        .map_err(AppError::internal)?;
        self.outbox.enqueue(&email).await
    }
}

/// Notify through `notifier` when one is attached.
pub(crate) async fn notify(
    notifier: Option<&Arc<SecurityNotifier>>,
    user_oid: UserOid,
    event: SecurityEvent,
) {
    if let Some(notifier) = notifier {
        notifier.notify(user_oid, event).await;
    }
}

/// Test doubles for a notifier whose queued notices a test can read.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Mutex;

    use identity_domain::user::{
        User,
        repository::{UserIdentifierUpdate, UserProfilePatch, UserRepositoryError},
    };
    use uuid::Uuid;

    use super::*;
    use crate::email::{
        EmailTemplateContent, EmailTemplateRenderError, RenderedEmail,
        settings::EmailDeliverySettings,
    };

    pub(crate) fn user(verified: bool) -> User {
        User {
            oid: UserOid::generate(),
            version: Uuid::new_v4(),
            email: "ada@example.com".to_owned(),
            email_normalized: "ada@example.com".to_owned(),
            name: "ada".to_owned(),
            name_normalized: "ada".to_owned(),
            given_name: None,
            family_name: None,
            middle_name: None,
            nickname: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zoneinfo: Some("Asia/Shanghai".to_owned()),
            locale: Some("zh-CN".to_owned()),
            theme: None,
            preferred_mfa_method: Default::default(),
            email_verified: verified,
            phone_number: None,
            phone_number_verified: None,
            address_formatted: None,
            address_street_address: None,
            address_locality: None,
            address_region: None,
            address_postal_code: None,
            address_country: None,
            failed_attempts: 0,
            enabled: true,
            locked: false,
            locked_until: None,
            required_actions: Default::default(),
            created_at: Timestamp::now(),
            updated_at: None,
        }
    }

    pub(crate) struct OneUser(pub(crate) User);

    #[async_trait]
    impl UserRepository for OneUser {
        async fn find_by_identifier(&self, _: &str) -> Result<User, UserRepositoryError> {
            Err(UserRepositoryError::UserNotFound)
        }

        async fn find_by_oid(&self, oid: UserOid) -> Result<Option<User>, UserRepositoryError> {
            Ok((oid == self.0.oid).then(|| self.0.clone()))
        }

        async fn increment_failed_attempts(
            &self,
            _: UserOid,
            _: i32,
            _: Timestamp,
        ) -> Result<i32, UserRepositoryError> {
            unreachable!("not used by security notices")
        }

        async fn reset_failed_attempts(&self, _: UserOid) -> Result<(), UserRepositoryError> {
            unreachable!("not used by security notices")
        }

        async fn update_identifier(
            &self,
            _: UserOid,
            _: UserIdentifierUpdate,
        ) -> Result<Option<User>, UserRepositoryError> {
            unreachable!("not used by security notices")
        }

        async fn update_profile(
            &self,
            _: UserOid,
            _: UserProfilePatch,
        ) -> Result<Option<User>, UserRepositoryError> {
            unreachable!("not used by security notices")
        }
    }

    /// Renders the context itself, so tests read what the template receives.
    pub(crate) struct ContextRenderer;

    impl EmailTemplateRenderer for ContextRenderer {
        fn render(
            &self,
            _: &EmailTemplateContent,
            context: &Value,
        ) -> Result<RenderedEmail, EmailTemplateRenderError> {
            Ok(RenderedEmail {
                subject: "notice".to_owned(),
                html: context.to_string(),
            })
        }
    }

    #[derive(Default)]
    pub(crate) struct RecordingOutbox(pub(crate) Mutex<Vec<OutboundEmail>>);

    #[async_trait]
    impl SecurityNotificationOutbox for RecordingOutbox {
        async fn enqueue(&self, email: &OutboundEmail) -> Result<(), AppError> {
            self.0.lock().unwrap().push(email.clone());
            Ok(())
        }
    }

    pub(crate) fn notifier(user: User, delivery: bool) -> (SecurityNotifier, Arc<RecordingOutbox>) {
        let outbox = Arc::new(RecordingOutbox::default());
        let mut email = EmailRuntimeSettings::default();
        if delivery {
            email.delivery = Setting::fixed(EmailDeliverySettings {
                enabled: true,
                host: "smtp.example.com".to_owned(),
                sender_address: "identity@example.com".to_owned(),
                ..EmailDeliverySettings::default()
            });
        }
        let notifier = SecurityNotifier {
            users: Arc::new(OneUser(user)),
            renderer: Arc::new(ContextRenderer),
            app: Setting::fixed(AppSettings {
                login_domain: Some("https://login.example.com".to_owned()),
                ..AppSettings::default()
            }),
            email,
            outbox: outbox.clone(),
        };
        (notifier, outbox)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SecurityEvent,
        test_support::{notifier, user},
    };
    use crate::user::CredentialType;
    use serde_json::Value;

    #[tokio::test]
    async fn an_added_passkey_is_reported_to_the_verified_address_in_the_accounts_zone() {
        let account = user(true);
        let (notifier, outbox) = notifier(account.clone(), true);

        notifier
            .notify(
                account.oid,
                SecurityEvent::AuthenticatorAdded(CredentialType::Passkey),
            )
            .await;

        let queued = outbox.0.lock().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].message.to_address, "ada@example.com");
        let context: Value = serde_json::from_str(&queued[0].message.html).unwrap();
        assert_eq!(context["event"], "authenticator_added");
        assert_eq!(context["method"], "passkey");
        assert_eq!(context["locale"], "zh-CN");
        assert_eq!(
            context["account_link"],
            "https://login.example.com/account/security"
        );
        assert!(
            context["occurred_at"]
                .as_str()
                .unwrap()
                .ends_with("(Asia/Shanghai)")
        );
    }

    #[tokio::test]
    async fn no_notice_goes_to_an_unverified_address_or_without_email_delivery() {
        for (verified, delivery) in [(false, true), (true, false)] {
            let account = user(verified);
            let (notifier, outbox) = notifier(account.clone(), delivery);

            notifier
                .notify(account.oid, SecurityEvent::PasswordChanged)
                .await;

            assert!(outbox.0.lock().unwrap().is_empty(), "{verified} {delivery}");
        }
    }
}
