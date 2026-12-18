use super::{
    ChallengeOutcome, LoginService, SessionContext, can_challenge_second_factor,
    second_factor_completion,
};
use crate::{
    error::{AppError, codes::auth},
    user::{CredentialData, CredentialType},
};
use identity_domain::authentication::{AMR_OTP, Login, LoginFailureReason, LoginOid, LoginStatus};
use tracing::error;

impl LoginService {
    pub(super) async fn challenge_otp(
        &self,
        login: Login,
        code: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        // A second factor may follow a password challenge, or it may directly
        // elevate an authorization interaction that is bound to an existing
        // session. Never accept OTP as a password replacement for an unbound
        // login.
        if !can_challenge_second_factor(&login) {
            return Err(auth::error::InvalidLoginState.into());
        }

        let max_failed_attempts = self.max_failed_attempts();
        if login.failed_attempts >= max_failed_attempts {
            self.fail_login_for_too_many_otp_attempts(login.oid).await;
            return Err(auth::error::TooManyAttempts.into());
        }

        // Resolve user from the login record — no identifier string needed.
        let user = self
            .user_repo
            .find_by_oid(login.user_oid.ok_or(auth::error::InvalidLoginState)?)
            .await?
            .ok_or(auth::error::UserNotFound)?;
        self.ensure_user_can_authenticate(&user).await?;

        // Load the OTP credential.
        let otp_credentials = self
            .credential_repo
            .find_by_user_oid_and_type(user.oid, CredentialType::Otp)
            .await?;

        let otp_cred = otp_credentials
            .into_iter()
            .find(|c| c.r#type == CredentialType::Otp)
            .ok_or_else(|| auth::error::CredentialTypeUnsupported::new("otp"))?;

        let otp_credential_oid = otp_cred.oid;
        let stored = match otp_cred.data {
            CredentialData::Otp(o) => o,
            _ => {
                return Err(auth::error::CredentialTypeUnsupported::new("otp").into());
            }
        };
        // A seed that cannot be opened is a server fault: it neither counts
        // as a wrong code nor lets the sign-in fall back to another factor.
        let seed = stored.secret.reference;
        let otp_data = self
            .sealer
            .open_record(otp_credential_oid.as_uuid(), stored)
            .map_err(AppError::internal)?;

        // Verify and atomically consume the matching TOTP time-step. The
        // conditional JSONB update prevents concurrent replay across nodes.
        let valid = match self.totp_verifier.verify(&otp_data, code)? {
            Some(counter) => {
                self.credential_repo
                    .consume_totp_counter(otp_credential_oid, seed, counter)
                    .await?
            }
            None => false,
        };

        if !valid {
            let login_attempts = self
                .login_repo
                .increment_failed_attempts(login.oid, Some(LoginFailureReason::InvalidOtp))
                .await?;
            let user_attempts = self
                .user_repo
                .increment_failed_attempts(
                    user.oid,
                    max_failed_attempts,
                    self.failed_attempt_lock_until(),
                )
                .await?;

            if login_attempts >= max_failed_attempts || user_attempts >= max_failed_attempts {
                self.fail_login_for_too_many_otp_attempts(login.oid).await;
                return Err(auth::error::TooManyAttempts.into());
            }
            return Err(auth::error::InvalidOtp.into());
        }

        self.user_repo.reset_failed_attempts(user.oid).await?;
        // A bound session from forced reauthentication is upgraded in place.
        let (amr, acr) = second_factor_completion(&login, AMR_OTP);
        self.complete_second_factor(login, user.oid, ctx, acr, &amr)
            .await
    }

    pub(super) async fn fail_login_for_too_many_otp_attempts(&self, login_oid: LoginOid) {
        if let Err(e) = self
            .login_repo
            .update_status(login_oid, LoginStatus::FAILED, None, None)
            .await
        {
            error!(error = %e, "failed to update login status after too many OTP attempts");
        }
    }
}
