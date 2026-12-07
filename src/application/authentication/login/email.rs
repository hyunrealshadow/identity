//! Email sign-in: a one-time code and a single-use link sent to the account's
//! verified email address, accepted instead of the password as the first
//! factor. A second factor the account has enrolled is still required.
//!
//! While the interaction conceals whether an account exists, the email is
//! composed and sent in the background and every outcome looks alike.

use identity_domain::{
    auth::{
        AMR_EMAIL, LoginFailureReason, LoginStatus,
        challenge::{AuthenticationChallenge, ChallengePurpose},
        model::Login,
    },
    data_protection::DataProtectionError,
    user::{User, UserOid},
};
use jiff::{SignedDuration, Timestamp};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tracing::warn;
use uuid::Uuid;

use super::{
    ChallengeOutcome, LoginService, SessionContext,
    email_delivery::{
        self, LoginEmailDependencies, LoginEmailDraft, LoginEmailKind, LoginEmailRecipient,
        LoginEmailSent, challenge_context, live_verifier,
    },
    requires_second_factor,
};
use crate::{
    email::{EmailTemplateKind, LinkToken, link_matches},
    error::{AppError, codes::auth},
    setting::{EmailDeliverySettings, SignInSettings},
};

/// Data-protection purpose of the stored sign-in code.
const EMAIL_CODE_PURPOSE: &str = "authentication.email_code";
const EMAIL_CODE_DIGITS: usize = 6;

/// Emails sent for this flow.
const EMAIL: LoginEmailKind = LoginEmailKind {
    purpose: ChallengePurpose::Authentication,
    template: EmailTemplateKind::SignInCode,
    login_status: LoginStatus::IDENTIFIER_VERIFIED,
    delivery_failed: |error| auth::error::EmailDeliveryFailed.with_source(error),
    resend_too_soon: |seconds| auth::error::EmailCodeResendTooSoon::new(seconds).into(),
};

/// A request to email a sign-in code for one login.
pub struct EmailCodeRequest {
    pub login_oid: Uuid,
    /// Locales the browser asked for, most preferred first. The account's
    /// own locale preference comes before them.
    pub locales: Vec<String>,
    /// The application being signed in to, for the message.
    pub application_name: Option<String>,
    /// The sign-in link up to its token: the token is appended as is.
    pub link_prefix: String,
}

/// Verifier state kept inside the delivery challenge state.
/// Never sent to a browser or written to logs.
#[derive(Serialize, Deserialize)]
struct EmailChallengeVerifier {
    /// The code, protected for [`EMAIL_CODE_PURPOSE`].
    code: String,
    /// SHA-256 of the link token, base64url.
    link: String,
}

/// Whether email sign-in is turned on and email can be sent.
#[must_use]
pub fn email_sign_in_available(sign_in: &SignInSettings, delivery: &EmailDeliverySettings) -> bool {
    sign_in.email_sign_in_enabled && delivery.is_configured()
}

/// Whether an account may receive a sign-in email.
#[must_use]
pub fn can_receive_email_code(user: &User) -> bool {
    user.enabled
        && user.email_verified
        && !user.email.trim().is_empty()
        && !user.is_effectively_locked(Timestamp::now())
}

impl LoginService {
    /// Whether this instance offers email sign-in right now.
    #[must_use]
    pub fn email_sign_in_available(&self) -> bool {
        self.email.is_some()
            && email_sign_in_available(
                &self.settings.sign_in.current(),
                &self.settings.email.delivery.current(),
            )
    }

    /// When another sign-in email may be requested for `login`, if one was
    /// sent while waiting for the first factor.
    pub async fn email_code_resend_available_at(
        &self,
        login: &Login,
    ) -> Result<Option<Timestamp>, AppError> {
        if login.status != LoginStatus::IDENTIFIER_VERIFIED {
            return Ok(None);
        }
        self.login_email_resend_available_at(login, EMAIL.purpose)
            .await
    }

    /// Email a sign-in code and link for a login waiting for its first factor.
    #[tracing::instrument(skip_all, name = "authentication.email_code.send")]
    pub async fn send_email_code(
        &self,
        request: EmailCodeRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let result = self.send_email_code_inner(request).await;
        self.record_login_email("authentication.email_code.sent", &result);
        result
    }

    async fn send_email_code_inner(
        &self,
        request: EmailCodeRequest,
    ) -> Result<LoginEmailSent, AppError> {
        let login = self.get(request.login_oid).await?;
        if login.expires_at <= Timestamp::now() {
            return Err(auth::error::LoginExpired.into());
        }
        if login.status != LoginStatus::IDENTIFIER_VERIFIED {
            return Err(auth::error::InvalidLoginState.into());
        }
        if !email_may_begin(&login) {
            return Err(unsupported());
        }
        let Some(dependencies) = self
            .email
            .clone()
            .filter(|_| self.email_sign_in_available())
        else {
            return Err(unsupported());
        };
        let concealed = login.concealed_identifier().is_some();
        let user = match login.user_oid {
            Some(user_oid) => {
                self.user_repo
                    .find_by_oid(UserOid::from_uuid(user_oid))
                    .await?
            }
            None => None,
        };
        let recipient = user.filter(can_receive_email_code);
        if recipient.is_none() && !concealed {
            return Err(unsupported());
        }

        let (generated, verifier) = if recipient.is_some() {
            let code = {
                let mut rng = rand::rng();
                (0..EMAIL_CODE_DIGITS)
                    .map(|_| char::from(b'0' + rng.random_range(0..10u8)))
                    .collect::<String>()
            };
            let link = LinkToken::generate();
            let protected_code = dependencies
                .protector
                .protect(EMAIL_CODE_PURPOSE, code.as_bytes())
                .await
                .map_err(AppError::from)?;
            let verifier = serde_json::to_value(EmailChallengeVerifier {
                code: protected_code,
                link: link.digest,
            })
            .map_err(AppError::internal)?;
            (Some((code, link.token)), Some(verifier))
        } else {
            (None, None)
        };

        let lifetime = email_delivery::duration(
            self.settings.email.policy.current().sign_in_code_lifetime(),
            SignedDuration::from_mins(10),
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
                let (code, token) = generated.unzip();
                json!({
                    "code": code,
                    "link": token.map(|token| format!("{}{token}", request.link_prefix)),
                    "expires_in_minutes": minutes,
                    "user": recipient
                        .as_ref()
                        .map(|user| json!({ "name": user.name, "email": user.email })),
                    "application": request
                        .application_name
                        .as_ref()
                        .map(|name| json!({ "name": name })),
                    "locale": locale,
                })
            },
        )
        .await
    }

    /// Verify an emailed code, or the token of an emailed link, as the first
    /// factor.
    pub(super) async fn challenge_email_otp(
        &self,
        login: Login,
        credential: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        if login.status != LoginStatus::IDENTIFIER_VERIFIED {
            return Err(auth::error::InvalidLoginState.into());
        }
        if !email_may_begin(&login) {
            return Err(unsupported());
        }
        let Some(dependencies) = self
            .email
            .clone()
            .filter(|_| self.email_sign_in_available())
        else {
            return Err(unsupported());
        };
        let max_failed_attempts = self.max_failed_attempts();
        if login.failed_attempts >= max_failed_attempts {
            self.fail_login_for_too_many_otp_attempts(login.oid).await;
            return Err(auth::error::TooManyAttempts.into());
        }
        let user = match login.user_oid {
            Some(user_oid) => {
                self.user_repo
                    .find_by_oid(UserOid::from_uuid(user_oid))
                    .await?
            }
            None => None,
        };
        let challenge = match &user {
            Some(user) => {
                dependencies
                    .challenges
                    .latest(challenge_context(EMAIL.purpose, user.oid.into(), login.oid))
                    .await?
            }
            None => None,
        };
        let verified = match &challenge {
            Some(challenge) => matches(&dependencies, challenge, credential.trim()).await?,
            None => false,
        };
        let (Some(user), Some(challenge), true) = (user, challenge, verified) else {
            return Err(self.reject_email_code(&login).await);
        };
        // Consume the challenge so neither its code nor its link is used twice.
        if dependencies
            .challenges
            .take(
                challenge_context(EMAIL.purpose, user.oid.into(), login.oid),
                challenge.id,
            )
            .await?
            .is_none()
        {
            return Err(self.reject_email_code(&login).await);
        }
        self.ensure_user_can_authenticate(&user).await?;
        if !user.email_verified {
            return Err(unsupported());
        }
        self.user_repo.reset_failed_attempts(user.oid).await?;
        self.login_repo.reset_failed_attempts(login.oid).await?;
        self.first_factor_verified(login, &user, AMR_EMAIL, ctx)
            .await
    }

    /// Count a wrong or unusable code against the login and its account.
    async fn reject_email_code(&self, login: &Login) -> AppError {
        let attempts = match self
            .login_repo
            .increment_failed_attempts(login.oid, Some(LoginFailureReason::InvalidOtp))
            .await
        {
            Ok(attempts) => attempts,
            Err(error) => return error.into(),
        };
        let max_failed_attempts = self.max_failed_attempts();
        let mut user_attempts = 0;
        if let Some(user_oid) = login.user_oid {
            match self
                .user_repo
                .increment_failed_attempts(
                    UserOid::from_uuid(user_oid),
                    max_failed_attempts,
                    self.failed_attempt_lock_until(),
                )
                .await
            {
                Ok(count) => user_attempts = count,
                Err(error) => return error.into(),
            }
        }
        // Reaching the account's lockout is not disclosed while the login
        // conceals the account.
        let account_locked =
            login.concealed_identifier().is_none() && user_attempts >= max_failed_attempts;
        if attempts >= max_failed_attempts || account_locked {
            self.fail_login_for_too_many_otp_attempts(login.oid).await;
            return auth::error::TooManyAttempts.into();
        }
        auth::error::InvalidOtp.into()
    }
}

/// Whether an emailed code may be the first factor of `login`. It cannot
/// begin a multi-factor authentication: email is not an authenticator (NIST
/// SP 800-63B-4 §3.1.3.1), so such a request asks for a password or a
/// passkey instead.
fn email_may_begin(login: &Login) -> bool {
    !requires_second_factor(login)
}

fn unsupported() -> AppError {
    auth::error::CredentialTypeUnsupported::new("email_otp").into()
}

/// Whether `credential` is the challenge's code or its link token.
async fn matches(
    dependencies: &LoginEmailDependencies,
    challenge: &AuthenticationChallenge,
    credential: &str,
) -> Result<bool, AppError> {
    let Some(verifier) = live_verifier::<EmailChallengeVerifier>(challenge) else {
        return Ok(false);
    };
    let is_code =
        credential.len() == EMAIL_CODE_DIGITS && credential.bytes().all(|b| b.is_ascii_digit());
    if is_code {
        return match dependencies
            .protector
            .unprotect(EMAIL_CODE_PURPOSE, &verifier.code)
            .await
        {
            Ok(code) => Ok(bool::from(code.as_slice().ct_eq(credential.as_bytes()))),
            Err(DataProtectionError::InvalidProtectedPayload) => {
                warn!("stored sign-in code could not be decoded");
                Ok(false)
            }
            Err(error) => {
                warn!(error = %error, "stored sign-in code could not be read");
                Err(error.into())
            }
        };
    }
    Ok(link_matches(credential, &verifier.link))
}
