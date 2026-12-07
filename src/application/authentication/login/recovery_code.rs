use super::{
    ChallengeOutcome, LoginService, SessionContext, can_challenge_second_factor,
    second_factor_completion,
};
use crate::{
    authentication::mfa::find_recovery_code,
    error::{AppError, codes::auth},
    user::{
        CredentialData, CredentialType, UserOid,
        security_notification::{SecurityEvent, notify},
    },
};
use identity_domain::auth::{AMR_RECOVERY_CODE, LoginFailureReason, model::Login};
use uuid::Uuid;

impl LoginService {
    pub(super) async fn challenge_recovery_code(
        &self,
        login: Login,
        code: &str,
        ctx: SessionContext,
    ) -> Result<ChallengeOutcome, AppError> {
        if !can_challenge_second_factor(&login) {
            return Err(auth::error::InvalidLoginState.into());
        }
        let max_failed_attempts = self.max_failed_attempts();
        if login.failed_attempts >= max_failed_attempts {
            self.fail_login_for_too_many_otp_attempts(login.oid).await;
            return Err(auth::error::TooManyAttempts.into());
        }
        let user_oid = UserOid::from_uuid(login.user_oid.ok_or(auth::error::InvalidLoginState)?);
        let user = self
            .user_repo
            .find_by_oid(user_oid)
            .await?
            .ok_or(auth::error::UserNotFound)?;
        self.ensure_user_can_authenticate(&user).await?;
        let credentials = self
            .credential_repo
            .find_by_user_oid_and_type(user_oid, CredentialType::RecoveryCode)
            .await?;
        let candidates = credentials
            .into_iter()
            .filter_map(|credential| match credential.data {
                CredentialData::RecoveryCode(stored) => Some((credential.oid, stored)),
                _ => None,
            })
            .collect();
        let matched = find_recovery_code(&self.password_hasher, code, candidates).await?;
        let Some(matched) = matched else {
            let login_attempts = self
                .login_repo
                .increment_failed_attempts(login.oid, Some(LoginFailureReason::InvalidRecoveryCode))
                .await?;
            let user_attempts = self
                .user_repo
                .increment_failed_attempts(
                    user_oid,
                    max_failed_attempts,
                    self.failed_attempt_lock_until(),
                )
                .await?;
            if login_attempts >= max_failed_attempts || user_attempts >= max_failed_attempts {
                self.fail_login_for_too_many_otp_attempts(login.oid).await;
                return Err(auth::error::TooManyAttempts.into());
            }
            return Err(auth::error::InvalidOtp.into());
        };
        if !self
            .credential_repo
            .consume_recovery_code_by_oid(matched)
            .await?
        {
            return Err(auth::error::InvalidOtp.into());
        }
        self.user_repo.reset_failed_attempts(user_oid).await?;
        notify(
            self.notifier.as_ref(),
            user_oid,
            SecurityEvent::RecoveryCodeUsed,
        )
        .await;
        let (amr, acr) = second_factor_completion(&login, AMR_RECOVERY_CODE);
        self.complete_second_factor(login, Uuid::from(user_oid), ctx, acr, &amr)
            .await
    }
}
