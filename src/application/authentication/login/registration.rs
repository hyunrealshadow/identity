//! Self-registration: someone without an account creates one from the
//! identifier step of a login.
//!
//! The email address comes first. A single-use link that belongs to the login
//! is emailed to it, and only someone who follows the link chooses a username
//! and password; the account is created with the address already verified.
//! The answer to the first step is the same whether or not the address has
//! an account: an address that already has one receives a notice instead of
//! a link, so the page never reveals which addresses are registered.
//!
//! Creating the account binds it to the login at its first factor, so the
//! person signs in with the new password and the login continues as any
//! other.

use identity_domain::{
    authentication::{
        AuthenticationChallenge, ChallengePurpose, DeliveryVerifier, Login, LoginOid, LoginStatus,
        NewAccount, RegistrationOutcome,
    },
    user::repository::UserIdentifierUpdate,
};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;

use super::{
    LoginService,
    email_delivery::{
        self, LoginEmailDependencies, LoginEmailDraft, LoginEmailKind, LoginEmailRecipient,
        LoginEmailSent, live_verifier,
    },
};
use crate::{
    authentication::{
        account::{validate_email, validate_username},
        password::run_password_hashing,
        password_policy::{validate_breached_password, validate_password_for_settings},
        settings::SignInSettings,
    },
    email::{EmailTemplateKind, LinkToken, link_matches, settings::EmailDeliverySettings},
    error::{
        AppError,
        codes::{account, auth},
    },
    observability::{BusinessEvent, EventValue},
};

/// Emails sent for this flow. A composition failure is always concealed.
const EMAIL: LoginEmailKind = LoginEmailKind {
    purpose: ChallengePurpose::Registration,
    template: EmailTemplateKind::Registration,
    login_status: LoginStatus::CREATED,
    delivery_failed: |error| auth::error::EmailDeliveryFailed.with_source(error),
    resend_too_soon: |seconds| auth::error::RegistrationResendTooSoon::new(seconds).into(),
};

/// A request to email a registration link for one login.
pub struct RegistrationRequest {
    pub login_oid: LoginOid,
    pub email: String,
    /// Locales the browser asked for, most preferred first.
    pub locales: Vec<String>,
    /// The registration page up to its token: the token is appended as is.
    pub link_prefix: String,
}

/// The address a registration link verifies, as shown on its page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationLink {
    pub email: String,
}

/// Whether self-registration is turned on and email can be sent.
#[must_use]
pub fn registration_available(sign_in: &SignInSettings, delivery: &EmailDeliverySettings) -> bool {
    sign_in.registration_enabled && delivery.is_configured()
}

/// Whether a login may create an account: it is still at its identifier
/// step and has no account or session bound.
fn login_accepts_registration(login: &Login) -> bool {
    login.status == LoginStatus::CREATED && login.user_oid.is_none() && login.session_oid.is_none()
}

fn unavailable() -> AppError {
    auth::error::RegistrationUnavailable.into()
}

fn link_invalid() -> AppError {
    auth::error::RegistrationLinkInvalid.into()
}

impl LoginService {
    fn registration_dependencies(&self) -> Option<LoginEmailDependencies> {
        self.email.clone().filter(|_| {
            self.registration_enabled
                && registration_available(
                    &self.settings.sign_in.current(),
                    &self.settings.email.delivery.current(),
                )
        })
    }

    /// Whether the identifier step of `login` offers creating an account.
    #[must_use]
    pub fn registration_offered(&self, login: &Login) -> bool {
        login_accepts_registration(login)
            && login.expires_at > Timestamp::now()
            && self.registration_dependencies().is_some()
    }

    /// When another registration email may be requested for `login`, if one
    /// was sent.
    pub async fn registration_resend_available_at(
        &self,
        login: &Login,
    ) -> Result<Option<Timestamp>, AppError> {
        if !login_accepts_registration(login) || !self.registration_enabled {
            return Ok(None);
        }
        self.login_email_resend_available_at(login, EMAIL.purpose)
            .await
    }

    /// Email a registration link, or a notice when the address already has
    /// an account. The response does not depend on which.
    #[tracing::instrument(skip_all, name = "authentication.registration.send")]
    pub async fn send_registration(
        &self,
        request: RegistrationRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let result = self.send_registration_inner(request).await;
        self.record_login_email("authentication.registration.sent", &result);
        result
    }

    async fn send_registration_inner(
        &self,
        request: RegistrationRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let login = self.get(request.login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Err(auth::error::LoginExpired.into());
        }
        if !login_accepts_registration(&login) {
            return Err(auth::error::InvalidLoginState.into());
        }
        let Some(dependencies) = self.registration_dependencies() else {
            return Err(unavailable());
        };
        let UserIdentifierUpdate::Email { value, normalized } = validate_email(&request.email)?
        else {
            return Err(account::error::EmailInvalid.with_field("email"));
        };
        let account_exists = dependencies
            .challenges
            .registration_email_exists(&normalized)
            .await?;
        let link = (!account_exists).then(LinkToken::generate);
        let (token, digest) = link.map(|link| (link.token, link.digest)).unzip();
        let verifier = DeliveryVerifier::Registration {
            link: digest,
            email: value.clone(),
            email_normalized: normalized,
        };

        let lifetime = email_delivery::duration(
            self.settings.email.policy.current().registration_lifetime(),
            SignedDuration::from_mins(15),
        );
        let link = token.map(|token| format!("{}{token}", request.link_prefix));
        // A notice or a link, depending on whether the address has an
        // account; the answer is the same either way.
        self.deliver_login_email(
            &dependencies,
            &EMAIL,
            LoginEmailDraft {
                login: &login,
                lifetime,
                recipient: Some(LoginEmailRecipient {
                    address: &value,
                    name: None,
                    account_email: None,
                    locales: request.locales.iter().map(String::as_str).collect(),
                }),
                verifier: Some(verifier),
                conceal_failure: true,
            },
            |minutes, locale| {
                json!({
                    "link": link,
                    "email": value,
                    "account_exists": link.is_none(),
                    "expires_in_minutes": minutes,
                    "locale": locale,
                })
            },
        )
        .await
    }

    /// The address a registration link of `login` verifies, without using
    /// the link. Lets the page refuse a stale link before anything is typed.
    pub async fn check_registration_link(
        &self,
        login_oid: LoginOid,
        token: &str,
    ) -> Result<RegistrationLink, AppError> {
        let (_, _, email, _) = self.matching_registration(login_oid, token).await?;
        Ok(RegistrationLink { email })
    }

    /// Create the account of a registration link and bind it to `login`.
    /// The password follows the same policy as any other new password. The
    /// link is used up only when the account is created.
    #[tracing::instrument(skip_all, name = "authentication.registration.complete")]
    pub async fn complete_registration(
        &self,
        login_oid: LoginOid,
        token: &str,
        username: &str,
        password: &str,
    ) -> Result<(), AppError> {
        let result = self
            .complete_registration_inner(login_oid, token, username, password)
            .await;
        let mut event = BusinessEvent::audit("authentication.registration.completed");
        event = match &result {
            Ok(()) => event.outcome("success"),
            Err(error) => event
                .outcome("rejected")
                .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
        };
        self.events.emit(event);
        result
    }

    async fn complete_registration_inner(
        &self,
        login_oid: LoginOid,
        token: &str,
        username: &str,
        password: &str,
    ) -> Result<(), AppError> {
        let (dependencies, challenge, email, email_normalized) =
            self.matching_registration(login_oid, token).await?;
        let UserIdentifierUpdate::Username {
            value: username,
            normalized: username_normalized,
        } = validate_username(username)?
        else {
            return Err(account::error::UsernameInvalid.with_field("username"));
        };
        let password_settings = self.settings.password.current();
        validate_password_for_settings(
            &password_settings,
            password,
            &[&username, &email],
            "new_password",
        )?;
        validate_breached_password(
            self.breach_checker.as_ref(),
            &password_settings,
            password,
            "new_password",
        )
        .await?;
        let options = password_settings.hash_options.clone();
        let hasher = std::sync::Arc::clone(&self.password_hasher);
        let plain = password.to_owned();
        let password = run_password_hashing(move || hasher.hash(&plain, &options)).await?;
        match dependencies
            .challenges
            .complete_registration(NewAccount {
                login_oid,
                challenge_oid: challenge.oid,
                username,
                username_normalized,
                email,
                email_normalized,
                password,
            })
            .await?
        {
            RegistrationOutcome::Registered => Ok(()),
            RegistrationOutcome::LinkInvalid => Err(link_invalid()),
            RegistrationOutcome::UsernameExists => Err(account::error::ValidationFailed
                .with_field_error("username", account::error::UsernameExists)),
            // The address got an account after the link was sent.
            RegistrationOutcome::EmailExists => Err(link_invalid()),
        }
    }

    /// The dependencies, challenge, and verified email of a link that is still valid.
    async fn matching_registration(
        &self,
        login_oid: LoginOid,
        token: &str,
    ) -> Result<
        (
            LoginEmailDependencies,
            AuthenticationChallenge,
            String,
            String,
        ),
        AppError,
    > {
        let login = self.get(login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Err(auth::error::LoginExpired.into());
        }
        if !login_accepts_registration(&login) {
            return Err(link_invalid());
        }
        let Some(dependencies) = self.registration_dependencies() else {
            return Err(unavailable());
        };
        let Some(challenge) = dependencies
            .challenges
            .latest_registration(login.oid)
            .await?
        else {
            return Err(link_invalid());
        };
        let Some((email, email_normalized)) = matching_verifier(&challenge, token.trim()) else {
            return Err(link_invalid());
        };
        Ok((dependencies, challenge, email, email_normalized))
    }
}

/// The challenge's email pair when `token` is its link token and the link is
/// still valid.
fn matching_verifier(challenge: &AuthenticationChallenge, token: &str) -> Option<(String, String)> {
    let DeliveryVerifier::Registration {
        link,
        email,
        email_normalized,
    } = live_verifier(challenge)?
    else {
        return None;
    };
    let expected = link.as_deref()?;
    (!token.is_empty() && link_matches(token, expected))
        .then(|| (email.clone(), email_normalized.clone()))
}
