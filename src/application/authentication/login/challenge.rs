use super::{ChallengeOutcome, LoginService, SessionContext};
use crate::{
    error::{
        AppError, ErrorCode,
        codes::auth::{self, AuthErrorCode},
    },
    observability::{BusinessEvent, EventValue, error_outcome},
    user::CredentialType,
};
use identity_domain::authentication::{LoginOid, LoginStatus};
use jiff::Timestamp;
use tracing::error;

impl LoginService {
    /// Step 2: Verify a credential and either create a session or signal that
    /// MFA is required.
    ///
    /// The user is resolved from the login record itself (via `login.user_oid`)
    /// so no identifier string needs to be re-submitted by the client.
    ///
    /// # Password flow
    /// - If the user has an OTP credential: returns [`ChallengeOutcome::MfaRequired`].
    /// - Otherwise: renews a matching browser session or creates a new session,
    ///   with `acr = AuthenticationContextClass::SingleFactor` and returns
    ///   [`ChallengeOutcome::Authenticated`].
    ///
    /// # OTP flow
    /// The login must enter `mfa_required` after its first factor is established
    /// by a password, an emailed code, or an existing session. Up to the
    /// configured maximum failed attempts of invalid codes are allowed per login
    /// flow; further attempts return [`AuthErrorCode::TooManyAttempts`] and
    /// invalidate the login. Creates or refreshes the bound session on success:
    /// at `AuthenticationContextClass::MultiFactor` with an internal expiry when
    /// the first factor was a password, otherwise at `SingleFactor`, because an
    /// emailed code is not an authenticator.
    #[tracing::instrument(skip_all, name = "authentication.challenge")]
    pub async fn challenge(
        &self,
        login_oid: LoginOid,
        credential_type: CredentialType,
        credential: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        let result = self
            .challenge_inner(login_oid, credential_type, credential, ctx)
            .await
            .map_err(|error| match error.error_code() {
                ErrorCode::Auth(
                    AuthErrorCode::InvalidCredential
                    | AuthErrorCode::InvalidAccountOrPassword
                    | AuthErrorCode::InvalidOtp,
                ) => error.with_field("credential"),
                _ => error,
            });
        self.record_authentication_result(login_oid, credential_type, &result);
        result
    }

    /// Emit the authentication result and session establishment events. The
    /// events never carry credentials, OTP codes or recovery codes.
    pub(super) fn record_authentication_result(
        &self,
        login_oid: LoginOid,
        credential_type: CredentialType,
        result: &Result<ChallengeOutcome, AppError>,
    ) {
        let factor = match credential_type {
            CredentialType::Password => "password",
            CredentialType::Otp => "otp",
            CredentialType::RecoveryCode => "recovery_code",
            CredentialType::Passkey => "passkey",
            CredentialType::EmailOtp => "email_otp",
        };
        match result {
            Ok(ChallengeOutcome::Authenticated { login, session }) => {
                let user_oid = login
                    .user_oid
                    .map(|oid| oid.as_uuid().to_string())
                    .unwrap_or_default();
                self.events.emit(
                    BusinessEvent::audit("authentication.result")
                        .attribute(
                            "login_oid",
                            EventValue::Text(login_oid.as_uuid().to_string()),
                        )
                        .outcome("success")
                        .reason("authenticated")
                        .attribute("factor", EventValue::Text(factor.to_owned()))
                        .attribute(
                            "user_oid",
                            EventValue::Pseudonymized {
                                purpose: "user_oid",
                                value: user_oid.clone(),
                            },
                        )
                        .attribute(
                            "session_oid",
                            EventValue::Pseudonymized {
                                purpose: "session_oid",
                                value: session.oid.as_uuid().to_string(),
                            },
                        )
                        .attribute(
                            "acr",
                            EventValue::Text(
                                session.acr.map(|acr| acr.to_string()).unwrap_or_default(),
                            ),
                        ),
                );
                self.events.emit(
                    BusinessEvent::business("session.established")
                        .attribute(
                            "login_oid",
                            EventValue::Text(login_oid.as_uuid().to_string()),
                        )
                        .outcome("success")
                        .attribute(
                            "user_oid",
                            EventValue::Pseudonymized {
                                purpose: "user_oid",
                                value: user_oid,
                            },
                        )
                        .attribute(
                            "session_oid",
                            EventValue::Pseudonymized {
                                purpose: "session_oid",
                                value: session.oid.as_uuid().to_string(),
                            },
                        ),
                );
            }
            Ok(ChallengeOutcome::MfaRequired { login }) => {
                self.events.emit(
                    BusinessEvent::audit("authentication.result")
                        .attribute(
                            "login_oid",
                            EventValue::Text(login_oid.as_uuid().to_string()),
                        )
                        .outcome("success")
                        .reason("mfa_required")
                        .attribute("factor", EventValue::Text(factor.to_owned()))
                        .attribute(
                            "user_oid",
                            EventValue::Pseudonymized {
                                purpose: "user_oid",
                                value: login
                                    .user_oid
                                    .map(|oid| oid.as_uuid().to_string())
                                    .unwrap_or_default(),
                            },
                        ),
                );
            }
            Ok(
                ChallengeOutcome::MfaEnrollmentRequired { login }
                | ChallengeOutcome::PasswordChangeRequired { login },
            ) => {
                let reason =
                    if matches!(result, Ok(ChallengeOutcome::PasswordChangeRequired { .. })) {
                        "password_change_required"
                    } else {
                        "mfa_enrollment_required"
                    };
                self.events.emit(
                    BusinessEvent::audit("authentication.result")
                        .attribute(
                            "login_oid",
                            EventValue::Text(login_oid.as_uuid().to_string()),
                        )
                        .outcome("success")
                        .reason(reason)
                        .attribute("factor", EventValue::Text(factor.to_owned()))
                        .attribute(
                            "user_oid",
                            EventValue::Pseudonymized {
                                purpose: "user_oid",
                                value: login
                                    .user_oid
                                    .map(|oid| oid.as_uuid().to_string())
                                    .unwrap_or_default(),
                            },
                        ),
                );
            }
            Err(error) => {
                let (outcome, reason) = authentication_outcome(error);
                self.events.emit(
                    BusinessEvent::audit("authentication.result")
                        .attribute(
                            "login_oid",
                            EventValue::Text(login_oid.as_uuid().to_string()),
                        )
                        .outcome(outcome)
                        .reason(reason)
                        .attribute("factor", EventValue::Text(factor.to_owned()))
                        .attribute("error_code", EventValue::Integer(i64::from(error.code()))),
                );
            }
        }
    }

    async fn challenge_inner(
        &self,
        login_oid: LoginOid,
        credential_type: CredentialType,
        credential: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        // Look up the login record (carries user_oid — no extra identifier needed).
        let login = self.prepare_challenge(login_oid).await?;

        // While the interaction conceals whether an account exists, only the
        // password and email sign-in are offered, with or without a matched
        // account; any other method is refused alike so the refusal reveals
        // nothing.
        let concealed = login.concealed_identifier().is_some();
        if concealed
            && !self
                .concealed_credential_types(&login)
                .contains(&credential_type)
        {
            return Err(auth::error::InvalidLoginState.into());
        }
        if login.user_oid.is_none() && !concealed {
            return Err(auth::error::InvalidLoginState.into());
        }

        // Check login expiry for all credential types.
        if login.expires_at <= Timestamp::now() {
            if let Err(e) = self
                .login_repo
                .update_status(login.oid, LoginStatus::EXPIRED, None, None)
                .await
            {
                error!(error = %e, "failed to update login status on expiry");
            }
            return Err(auth::error::LoginExpired.into());
        }

        let hash_options = self.settings.password.current().hash_options.clone();

        match credential_type {
            CredentialType::Passkey => self.challenge_passkey(login, credential, ctx).await,
            CredentialType::Password => {
                self.challenge_password(login, credential, &hash_options, ctx)
                    .await
            }
            CredentialType::Otp => self.challenge_otp(login, credential, ctx).await,
            CredentialType::RecoveryCode => {
                self.challenge_recovery_code(login, credential, ctx).await
            }
            CredentialType::EmailOtp => self.challenge_email_otp(login, credential, ctx).await,
        }
    }
}

/// Bounded reason categories for authentication failures. Expected credential
/// rejections stay `rejected`; only unexpected internal failures are
/// `failure`.
fn authentication_outcome(error: &AppError) -> (&'static str, &'static str) {
    match error.error_code() {
        ErrorCode::Auth(
            AuthErrorCode::InvalidCredential
            | AuthErrorCode::InvalidAccountOrPassword
            | AuthErrorCode::InvalidOtp,
        ) => ("rejected", "invalid_credential"),
        ErrorCode::Auth(AuthErrorCode::TooManyAttempts) => ("rejected", "too_many_attempts"),
        ErrorCode::Auth(AuthErrorCode::UserLocked) => ("rejected", "account_locked"),
        ErrorCode::Auth(AuthErrorCode::UserDisabled) => ("rejected", "account_disabled"),
        ErrorCode::Auth(AuthErrorCode::LoginExpired) => ("rejected", "login_expired"),
        ErrorCode::Auth(AuthErrorCode::InvalidLoginState) => ("rejected", "invalid_state"),
        ErrorCode::Auth(AuthErrorCode::UserNotFound) => ("rejected", "not_found"),
        _ => error_outcome(error),
    }
}
