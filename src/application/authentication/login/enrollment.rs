//! Progressive second-factor enrollment inside a login interaction.
//!
//! When the authorization request requires a multi-factor class and the user
//! verified a password but has no second factor, the interaction enters
//! `mfa_enrollment_required`. The user chooses what to add: a passkey, which
//! is registered on this device and then asserted (establishing `phr`), or a
//! TOTP authenticator, whose first valid code is the second factor that
//! completes multi-factor authentication.
//!
//! A `phr` request enters the same phase after a second factor other than a
//! passkey (or a password, for a user without one). The user registers a
//! passkey on this device and then authenticates with it. The pending enrollment is bound to the
//! login record so a reload or a rejected code resumes the same secret.

use super::{ChallengeOutcome, LoginService, SessionContext, second_factor_completion};
use crate::{
    authentication::{
        mfa::{BeginTotpEnrollment, MfaService},
        passkey::{PasskeyChallengeOptions, PasskeyService, WebAuthnClientResponse},
    },
    error::{
        AppError,
        codes::auth::{self, AuthErrorCode},
    },
    user::{CredentialType, OtpAlgorithm, User},
};
use identity_domain::authentication::{
    AMR_OTP, AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod,
    ChallengeOid, ChallengePayload, ChallengePurpose, ChallengeRepository,
    ChallengeRepositoryError, Login, LoginFailureReason, LoginOid, LoginStatus,
    PasskeyChallengeOid, TotpEnrollmentPayload,
};
use jiff::Timestamp;
use std::sync::Arc;
use tracing::error;

/// Collaborators needed to enroll a second factor during sign-in.
pub struct LoginMfaEnrollmentDependencies {
    pub mfa: Arc<MfaService>,
    pub challenges: Arc<dyn ChallengeRepository>,
}

/// What the sign-in page presents for a pending TOTP enrollment. The
/// protected enrollment token stays on the server.
#[derive(Clone)]
pub struct LoginTotpEnrollment {
    pub secret: String,
    pub otp_auth_uri: String,
    /// Shown before confirmation; empty when the user already has codes.
    pub recovery_codes: Vec<String>,
    pub algorithm: OtpAlgorithm,
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for LoginTotpEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoginTotpEnrollment")
            .field("secret", &"[REDACTED]")
            .field("otp_auth_uri", &"[REDACTED]")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .field("algorithm", &self.algorithm)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// What the sign-in page presents for passkey registration in the
/// enrollment phase.
pub struct LoginPasskeyEnrollment {
    pub options: PasskeyChallengeOptions,
    /// Shown before registration; empty when the user already has codes.
    pub recovery_codes: Vec<String>,
}

impl std::fmt::Debug for LoginPasskeyEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoginPasskeyEnrollment")
            .field("challenge_id", &self.options.challenge_id)
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .finish_non_exhaustive()
    }
}

impl LoginService {
    /// Begin, or resume, the TOTP enrollment bound to this login.
    #[tracing::instrument(skip_all, name = "authentication.mfa_enrollment.prepare")]
    pub async fn mfa_enrollment(
        &self,
        login_oid: LoginOid,
        issuer: &str,
    ) -> Result<LoginTotpEnrollment, AppError> {
        let enrollment = self.enrollment_dependencies()?;
        let (login, user) = self
            .enrollment_login(login_oid, CredentialType::Otp)
            .await?;
        let context = enrollment_context(&login, &user);
        if let Some(challenge) = enrollment.challenges.latest(context).await?
            && let Ok(token) = enrollment_token(&challenge)
            && let Ok(resumed) = enrollment
                .mfa
                .resume_totp_enrollment(user.oid, &token, issuer, &user.email)
                .await
        {
            return Ok(resumed.into());
        }

        let begun = enrollment
            .mfa
            .begin_totp_enrollment(user.oid, issuer, &user.email)
            .await?;
        store_enrollment(enrollment, context, &login, &begun).await?;
        Ok(begun.into())
    }

    /// Switch the pending secret to another HMAC algorithm for authenticator
    /// apps that ignore the default one. The secret itself is unchanged.
    #[tracing::instrument(skip_all, name = "authentication.mfa_enrollment.change_algorithm")]
    pub async fn change_mfa_enrollment_algorithm(
        &self,
        login_oid: LoginOid,
        issuer: &str,
        algorithm: OtpAlgorithm,
    ) -> Result<LoginTotpEnrollment, AppError> {
        let enrollment = self.enrollment_dependencies()?;
        let (login, user) = self
            .enrollment_login(login_oid, CredentialType::Otp)
            .await?;
        let context = enrollment_context(&login, &user);
        let challenge = enrollment
            .challenges
            .latest(context)
            .await?
            .ok_or(auth::error::InvalidTotpEnrollment)?;
        let token = enrollment_token(&challenge)?;
        let changed = enrollment
            .mfa
            .change_totp_enrollment_algorithm(user.oid, &token, issuer, &user.email, algorithm)
            .await?;
        enrollment.challenges.take(context, challenge.oid).await?;
        store_enrollment(enrollment, context, &login, &changed).await?;
        Ok(changed.into())
    }

    /// Confirm the pending authenticator with a current code. The verified
    /// code is the second factor: the login completes at AAL2.
    #[tracing::instrument(skip_all, name = "authentication.mfa_enrollment.confirm")]
    pub async fn confirm_mfa_enrollment(
        &self,
        login_oid: LoginOid,
        code: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        let result = self
            .confirm_mfa_enrollment_inner(login_oid, code, ctx)
            .await;
        self.record_authentication_result(login_oid, CredentialType::Otp, &result);
        result
    }

    async fn confirm_mfa_enrollment_inner(
        &self,
        login_oid: LoginOid,
        code: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        let enrollment = self.enrollment_dependencies()?;
        let (login, user) = self
            .enrollment_login(login_oid, CredentialType::Otp)
            .await?;
        let max_failed_attempts = self.max_failed_attempts();
        if login.failed_attempts >= max_failed_attempts {
            self.fail_login_for_too_many_otp_attempts(login.oid).await;
            return Err(auth::error::TooManyAttempts.into());
        }
        let challenge = enrollment
            .challenges
            .latest(enrollment_context(&login, &user))
            .await?
            .ok_or(auth::error::InvalidTotpEnrollment)?;
        let token = enrollment_token(&challenge)?;

        match enrollment
            .mfa
            .confirm_totp_enrollment_for_login(user.oid, &token, code, login.oid)
            .await
        {
            Ok(_) => {}
            Err(error) => {
                if error.is(AuthErrorCode::InvalidOtp) {
                    let attempts = self
                        .login_repo
                        .increment_failed_attempts(login.oid, Some(LoginFailureReason::InvalidOtp))
                        .await?;
                    if attempts >= max_failed_attempts {
                        self.fail_login_for_too_many_otp_attempts(login.oid).await;
                        return Err(auth::error::TooManyAttempts.into());
                    }
                }
                return Err(error);
            }
        }

        // The authenticator is now enrolled. If completing the session fails,
        // the next attempt is routed to an ordinary OTP challenge.
        let (amr, acr) = second_factor_completion(&login, AMR_OTP);
        self.complete_authentication(login, user.oid, ctx, acr, &amr)
            .await
    }

    /// Prepare passkey registration in the enrollment phase: chosen by the
    /// user of a multi-factor interaction, or required by a `phr` one whose
    /// user verified a second factor other than a passkey. Recovery codes are
    /// generated for a user without any and stored with the new passkey.
    #[tracing::instrument(skip_all, name = "authentication.passkey_enrollment.prepare")]
    pub async fn passkey_enrollment(
        &self,
        login_oid: LoginOid,
    ) -> Result<LoginPasskeyEnrollment, AppError> {
        let enrollment = self.enrollment_dependencies()?;
        let passkeys = self.passkey_service()?;
        let (login, user) = self
            .enrollment_login(login_oid, CredentialType::Passkey)
            .await?;
        let recovery = enrollment
            .mfa
            .prepare_recovery_code_enrollment(user.oid)
            .await?;
        let credentials = enrollment
            .mfa
            .registration_recovery_codes(user.oid, recovery.enrollment_token.as_deref())
            .await?;
        let options = passkeys
            .begin_registration_for_login(user.oid, login.oid, &user.email, credentials)
            .await?;
        Ok(LoginPasskeyEnrollment {
            options,
            recovery_codes: recovery.recovery_codes,
        })
    }

    /// Store the passkey registered in this interaction. The login then asks
    /// for an assertion with a passkey, which establishes `phr`.
    #[tracing::instrument(skip_all, name = "authentication.passkey_enrollment.confirm")]
    pub async fn confirm_passkey_enrollment(
        &self,
        login_oid: LoginOid,
        challenge_id: PasskeyChallengeOid,
        name: &str,
        credential: WebAuthnClientResponse,
    ) -> Result<Login, AppError> {
        let passkeys = self.passkey_service()?;
        let (mut login, user) = self
            .enrollment_login(login_oid, CredentialType::Passkey)
            .await?;
        passkeys
            .finish_registration_for_login(user.oid, login.oid, challenge_id, name, credential)
            .await?;
        self.login_repo
            .update_status(login.oid, LoginStatus::MFA_REQUIRED, None, None)
            .await?;
        login.status = LoginStatus::MFA_REQUIRED;
        Ok(login)
    }

    fn enrollment_dependencies(&self) -> Result<&LoginMfaEnrollmentDependencies, AppError> {
        self.mfa_enrollment
            .as_ref()
            .ok_or_else(|| auth::error::InvalidLoginState.into())
    }

    fn passkey_service(&self) -> Result<&PasskeyService, AppError> {
        self.passkeys
            .as_deref()
            .ok_or_else(|| auth::error::CredentialTypeUnsupported::new("passkey").into())
    }

    /// The enrollment-phase login and its user, when the requested class asks
    /// for a `method` credential.
    async fn enrollment_login(
        &self,
        login_oid: LoginOid,
        method: CredentialType,
    ) -> Result<(Login, User), AppError> {
        let login = self.prepare_challenge(login_oid).await?;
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
        if login.status != LoginStatus::MFA_ENROLLMENT_REQUIRED
            || !self.enrollment_methods(&login).contains(&method)
        {
            return Err(auth::error::InvalidLoginState.into());
        }
        let user_oid = login.user_oid.ok_or(auth::error::InvalidLoginState)?;
        let user = self.get_user(user_oid).await?;
        self.ensure_user_can_authenticate(&user).await?;
        Ok((login, user))
    }
}

impl From<BeginTotpEnrollment> for LoginTotpEnrollment {
    fn from(enrollment: BeginTotpEnrollment) -> Self {
        Self {
            secret: enrollment.secret,
            otp_auth_uri: enrollment.otp_auth_uri,
            recovery_codes: enrollment.recovery_codes,
            algorithm: enrollment.algorithm,
            expires_at: enrollment.expires_at,
        }
    }
}

async fn store_enrollment(
    enrollment: &LoginMfaEnrollmentDependencies,
    context: ChallengeContext,
    login: &Login,
    pending: &BeginTotpEnrollment,
) -> Result<(), AppError> {
    enrollment
        .challenges
        .store(
            context,
            AuthenticationChallenge {
                oid: ChallengeOid::generate(),
                payload: ChallengePayload::TotpEnrollment(TotpEnrollmentPayload {
                    enrollment_token: pending.enrollment_token.clone(),
                }),
                expires_at: pending.expires_at.min(login.expires_at),
            },
        )
        .await
        // The owning login left the enrollment phase concurrently.
        .map_err(|error| match error {
            ChallengeRepositoryError::OwnerNotFound => auth::error::InvalidLoginState.into(),
            other => AppError::from(other),
        })
}

fn enrollment_context(login: &Login, user: &User) -> ChallengeContext {
    ChallengeContext {
        user_oid: user.oid,
        binding: ChallengeBinding::Login(login.oid),
        method: ChallengeMethod::Totp,
        purpose: ChallengePurpose::CredentialRegistration,
    }
}

fn enrollment_token(challenge: &AuthenticationChallenge) -> Result<String, AppError> {
    match &challenge.payload {
        ChallengePayload::TotpEnrollment(payload) => Ok(payload.enrollment_token.clone()),
        _ => Err(auth::error::InvalidTotpEnrollment.into()),
    }
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;

    use super::LoginTotpEnrollment;
    use crate::user::OtpAlgorithm;

    #[test]
    fn debug_redacts_login_totp_enrollment_secrets() {
        let enrollment = LoginTotpEnrollment {
            secret: "JBSWY3DPEHPK3PXP".to_owned(),
            otp_auth_uri: "otpauth://totp/Identity:alice?secret=JBSWY3DPEHPK3PXP".to_owned(),
            recovery_codes: vec!["ABCD-1234".to_owned()],
            algorithm: OtpAlgorithm::Sha256,
            expires_at: Timestamp::now(),
        };
        let debug = format!("{enrollment:?}");
        assert!(!debug.contains("JBSWY3DPEHPK3PXP"));
        assert!(!debug.contains("ABCD-1234"));
    }
}
