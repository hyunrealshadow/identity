use super::*;

const RECOVERY_ENROLLMENT_PURPOSE: &str = "identity.mfa.recovery-enrollment.v1";

#[derive(Clone)]
pub struct RecoveryCodeEnrollment {
    pub recovery_codes: Vec<String>,
    pub enrollment_token: Option<String>,
}

impl std::fmt::Debug for RecoveryCodeEnrollment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryCodeEnrollment")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .field(
                "enrollment_token",
                &self.enrollment_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct PendingRecoveryCodeEnrollment {
    user_oid: Uuid,
    expires_at: Timestamp,
    credentials: Vec<RecoveryCodeDto>,
}

impl MfaService {
    /// Prepare a batch for display before adding an MFA method. It is persisted
    /// together with the new credential, so cancelling enrollment changes nothing.
    pub async fn prepare_recovery_code_enrollment(
        &self,
        user_oid: UserOid,
    ) -> Result<RecoveryCodeEnrollment, AppError> {
        if self.status(user_oid).await?.recovery_codes_remaining > 0 {
            return Ok(RecoveryCodeEnrollment {
                recovery_codes: Vec::new(),
                enrollment_token: None,
            });
        }
        let (recovery_codes, credentials) = self.generate_recovery_codes().await?;
        let pending = PendingRecoveryCodeEnrollment {
            user_oid: user_oid.as_uuid(),
            expires_at: Timestamp::now() + ENROLLMENT_LIFETIME,
            credentials: credentials.iter().map(RecoveryCodeDto::from).collect(),
        };
        let token = self
            .data_protector
            .protect(
                RECOVERY_ENROLLMENT_PURPOSE,
                &to_vec(&pending).map_err(AppError::internal)?,
            )
            .await?;
        Ok(RecoveryCodeEnrollment {
            recovery_codes,
            enrollment_token: Some(token),
        })
    }

    /// Resolve a protected account-bound batch, or require existing recovery
    /// codes. The credential repository rechecks the invariant under its lock.
    pub async fn registration_recovery_codes(
        &self,
        user_oid: UserOid,
        enrollment_token: Option<&str>,
    ) -> Result<Vec<RecoveryCodeCredentialData>, AppError> {
        let invalid = || auth::error::InvalidMfaEnrollment.into_error();
        let Some(token) = enrollment_token else {
            return if self.status(user_oid).await?.recovery_codes_remaining > 0 {
                Ok(Vec::new())
            } else {
                Err(invalid())
            };
        };
        let plaintext = self
            .data_protector
            .unprotect(RECOVERY_ENROLLMENT_PURPOSE, token)
            .await
            .map_err(|_| invalid())?;
        let pending: PendingRecoveryCodeEnrollment =
            from_slice(&plaintext).map_err(|_| invalid())?;
        if pending.user_oid != user_oid.as_uuid() || pending.expires_at <= Timestamp::now() {
            return Err(invalid());
        }
        Ok(pending
            .credentials
            .into_iter()
            .map(RecoveryCodeCredentialData::from)
            .collect())
    }
}
