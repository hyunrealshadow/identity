//! Password reset: someone who forgot their password asks, from the password
//! step of a login, for a single-use link sent to the account's verified
//! email address, and sets a new password with it.
//!
//! The link belongs to that login. Using it replaces the password, ends every
//! session of the account with its grants, and closes the account's other
//! pending logins; the login it came from stays at its first factor so the
//! account signs in with the new password, and any second factor it has
//! enrolled is still required.
//!
//! While the login conceals the account, the answer to a send is the same
//! whether or not the identifier matched one.

use identity_domain::{
    auth::{
        LoginStatus,
        challenge::{AuthenticationChallenge, ChallengePurpose},
        model::Login,
    },
    user::User,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::{
    LoginService,
    email_delivery::{
        self, LoginEmailDependencies, LoginEmailDraft, LoginEmailKind, LoginEmailRecipient,
        LoginEmailSent, challenge_context, live_verifier,
    },
};
use crate::{
    email::{EmailTemplateKind, LinkToken, link_matches},
    error::{AppError, codes::auth},
    observability::{BusinessEvent, EventValue},
    setting::{EmailDeliverySettings, SignInSettings},
    user::{CredentialType, UserOid},
};
use identity_domain::user::repository::PasswordReplacementKind;

/// Emails sent for this flow.
const EMAIL: LoginEmailKind = LoginEmailKind {
    purpose: ChallengePurpose::PasswordReset,
    template: EmailTemplateKind::PasswordReset,
    login_status: LoginStatus::IDENTIFIER_VERIFIED,
    delivery_failed: |error| auth::error::PasswordResetDeliveryFailed.with_source(error),
    resend_too_soon: |seconds| auth::error::PasswordResetResendTooSoon::new(seconds).into(),
};

/// A request to email a password reset link for one login.
pub struct PasswordResetRequest {
    pub login_oid: Uuid,
    /// Locales the browser asked for, most preferred first. The account's
    /// own locale preference comes before them.
    pub locales: Vec<String>,
    /// The reset page up to its token: the token is appended as is.
    pub link_prefix: String,
}

/// Verifier state kept inside the delivery challenge state.
/// Never sent to a browser or written to logs.
#[derive(Serialize, Deserialize)]
struct PasswordResetVerifier {
    /// SHA-256 of the link token, base64url.
    link: String,
}

/// Whether password reset is turned on and email can be sent.
#[must_use]
pub fn password_reset_available(
    sign_in: &SignInSettings,
    delivery: &EmailDeliverySettings,
) -> bool {
    sign_in.password_reset_enabled && delivery.is_configured()
}

/// Whether an account may receive a password reset email. A lockout from
/// failed attempts does not prevent it: the reset ends that lockout.
#[must_use]
pub fn can_receive_password_reset(user: &User) -> bool {
    user.enabled
        && user.email_verified
        && !user.email.trim().is_empty()
        && !user.is_permanently_locked()
}

/// Whether a login may ask for a reset: it waits for its first factor and
/// did not start from an existing session, which a reset would end.
fn login_accepts_reset(login: &Login) -> bool {
    login.status == LoginStatus::IDENTIFIER_VERIFIED && login.session_oid.is_none()
}

impl LoginService {
    fn password_reset_dependencies(&self) -> Option<LoginEmailDependencies> {
        self.email.clone().filter(|_| {
            password_reset_available(
                &self.settings.sign_in.current(),
                &self.settings.email.delivery.current(),
            )
        })
    }

    /// Whether the password step of `login` offers a reset. While the login
    /// conceals the account it is offered for every identifier.
    pub async fn password_reset_offered(&self, login: &Login) -> Result<bool, AppError> {
        if !login_accepts_reset(login) || self.password_reset_dependencies().is_none() {
            return Ok(false);
        }
        if login.concealed_identifier().is_some() {
            return Ok(true);
        }
        match login.user_oid {
            Some(user_oid) => {
                self.account_accepts_reset(UserOid::from_uuid(user_oid))
                    .await
            }
            None => Ok(false),
        }
    }

    async fn account_accepts_reset(&self, user_oid: UserOid) -> Result<bool, AppError> {
        let Some(user) = self.user_repo.find_by_oid(user_oid).await? else {
            return Ok(false);
        };
        if !can_receive_password_reset(&user) {
            return Ok(false);
        }
        Ok(self
            .credential_repo
            .count_active_by_user_oid_and_type(user_oid, CredentialType::Password)
            .await?
            > 0)
    }

    /// When another reset email may be requested for `login`, if one was sent.
    pub async fn password_reset_resend_available_at(
        &self,
        login: &Login,
    ) -> Result<Option<Timestamp>, AppError> {
        if !login_accepts_reset(login) {
            return Ok(None);
        }
        self.login_email_resend_available_at(login, EMAIL.purpose)
            .await
    }

    /// Email a password reset link for a login waiting for its first factor.
    #[tracing::instrument(skip_all, name = "authentication.password_reset.send")]
    pub async fn send_password_reset(
        &self,
        request: PasswordResetRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let result = self.send_password_reset_inner(request).await;
        self.record_login_email("authentication.password_reset.sent", &result);
        result
    }

    async fn send_password_reset_inner(
        &self,
        request: PasswordResetRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let login = self.get(request.login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Err(auth::error::LoginExpired.into());
        }
        if !login_accepts_reset(&login) {
            return Err(auth::error::InvalidLoginState.into());
        }
        let Some(dependencies) = self.password_reset_dependencies() else {
            return Err(unavailable());
        };
        let concealed = login.concealed_identifier().is_some();
        let recipient = match login.user_oid {
            Some(user_oid)
                if self
                    .account_accepts_reset(UserOid::from_uuid(user_oid))
                    .await? =>
            {
                self.user_repo
                    .find_by_oid(UserOid::from_uuid(user_oid))
                    .await?
            }
            _ => None,
        };
        if recipient.is_none() && !concealed {
            return Err(unavailable());
        }

        let (token, verifier) = if recipient.is_some() {
            let link = LinkToken::generate();
            let verifier = serde_json::to_value(PasswordResetVerifier { link: link.digest })
                .map_err(AppError::internal)?;
            (Some(link.token), Some(verifier))
        } else {
            (None, None)
        };

        let lifetime = email_delivery::duration(
            self.settings
                .email
                .policy
                .current()
                .password_reset_lifetime(),
            SignedDuration::from_mins(15),
        );
        self.deliver_login_email(
            &dependencies,
            &EMAIL,
            LoginEmailDraft {
                login: &login,
                lifetime,
                recipient: recipient
                    .as_ref()
                    .map(|user| LoginEmailRecipient::account(user, &request.locales)),
                verifier,
                conceal_failure: concealed,
            },
            |minutes, locale| {
                json!({
                    "link": token.map(|token| format!("{}{token}", request.link_prefix)),
                    "expires_in_minutes": minutes,
                    "user": recipient
                        .as_ref()
                        .map(|user| json!({ "name": user.name, "email": user.email })),
                    "locale": locale,
                })
            },
        )
        .await
    }

    /// Whether `token` is the current reset link of `login`, without using it.
    /// Lets the reset page refuse a stale link before a new password is typed.
    pub async fn check_password_reset_link(
        &self,
        login_oid: Uuid,
        token: &str,
    ) -> Result<(), AppError> {
        self.matching_reset(login_oid, token).await.map(|_| ())
    }

    /// Replace the password with the reset link `token` of `login`.
    ///
    /// The new password follows the same policy as a password change, and a
    /// password the policy refuses leaves the link usable. Once the password
    /// is accepted the link is used up before it is stored, so two submits
    /// cannot both replace it; a failure while storing it costs the link.
    #[tracing::instrument(skip_all, name = "authentication.password_reset.complete")]
    pub async fn reset_password(
        &self,
        login_oid: Uuid,
        token: &str,
        new_password: &str,
    ) -> Result<(), AppError> {
        let result = self
            .reset_password_inner(login_oid, token, new_password)
            .await;
        let mut event = BusinessEvent::audit("authentication.password_reset.completed");
        event = match &result {
            Ok(revoked) => event
                .outcome("success")
                .attribute("revoked_sessions", EventValue::Integer(i64::from(*revoked))),
            Err(error) => event
                .outcome("rejected")
                .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
        };
        self.events.emit(event);
        result.map(|_| ())
    }

    async fn reset_password_inner(
        &self,
        login_oid: Uuid,
        token: &str,
        new_password: &str,
    ) -> Result<u32, AppError> {
        let (dependencies, login, user_oid, challenge_id) =
            self.matching_reset(login_oid, token).await?;
        if !self.account_accepts_reset(user_oid).await? {
            return Err(unavailable());
        }
        let prepared = self.prepare_password_change(user_oid, new_password).await?;
        // Use the link up before the password changes, so it works only once.
        if dependencies
            .challenges
            .take(
                challenge_context(EMAIL.purpose, user_oid.into(), login.oid),
                challenge_id,
            )
            .await?
            .is_none()
        {
            return Err(link_invalid());
        }
        self.replace_prepared_password(
            user_oid,
            &prepared,
            PasswordReplacementKind::Reset { login: login.oid },
        )
        .await
    }

    /// The login, account and challenge of a reset link that is still valid.
    async fn matching_reset(
        &self,
        login_oid: Uuid,
        token: &str,
    ) -> Result<(LoginEmailDependencies, Login, UserOid, Uuid), AppError> {
        let login = self.get(login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Err(auth::error::LoginExpired.into());
        }
        if !login_accepts_reset(&login) {
            return Err(link_invalid());
        }
        let Some(dependencies) = self.password_reset_dependencies() else {
            return Err(unavailable());
        };
        let Some(user_oid) = login.user_oid else {
            return Err(link_invalid());
        };
        let Some(challenge) = dependencies
            .challenges
            .latest(challenge_context(EMAIL.purpose, user_oid, login.oid))
            .await?
        else {
            return Err(link_invalid());
        };
        if !matches(&challenge, token.trim()) {
            return Err(link_invalid());
        }
        Ok((
            dependencies,
            login,
            UserOid::from_uuid(user_oid),
            challenge.id,
        ))
    }
}

fn unavailable() -> AppError {
    auth::error::PasswordResetUnavailable.into()
}

fn link_invalid() -> AppError {
    auth::error::PasswordResetLinkInvalid.into()
}

/// Whether `token` is the challenge's link token and the link is still valid.
fn matches(challenge: &AuthenticationChallenge, token: &str) -> bool {
    live_verifier::<PasswordResetVerifier>(challenge)
        .is_some_and(|verifier| !token.is_empty() && link_matches(token, &verifier.link))
}
