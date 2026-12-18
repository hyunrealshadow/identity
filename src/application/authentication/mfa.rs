use std::{fmt, sync::Arc};

use jiff::{SignedDuration, Timestamp};
use rand::{RngExt, rng};
use serde::{Deserialize, Serialize};
use serde_json::{from_slice, to_vec};
use uuid::Uuid;

use super::credential_dto::RecoveryCodeDto;
use crate::{
    authentication::{
        password::{HashOptions, PasswordHasher, VerifyResult, run_password_hashing},
        totp::{TotpError, TotpVerifier},
    },
    data_protection::DataProtector,
    error::{AppError, codes::auth},
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink},
    secret::SecretSealer,
    user::{
        CredentialType, OtpAlgorithm, OtpCredentialData, RecoveryCodeCredentialData,
        UserCredentialOid, UserOid,
        security_notification::{SecurityEvent, SecurityNotifier, notify},
    },
};
use identity_domain::{authentication::LoginOid, user::repository::UserCredentialRepository};

const ENROLLMENT_PURPOSE: &str = "identity.mfa.totp-enrollment.v1";
const ENROLLMENT_LIFETIME: SignedDuration = SignedDuration::from_mins(10);
const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_CODE_LENGTH: usize = 8;

mod recovery;
pub use recovery::RecoveryCodeEnrollment;

pub struct GeneratedTotpEnrollment {
    pub credential: OtpCredentialData,
    pub otp_auth_uri: String,
}

pub trait TotpEnrollmentGenerator: Send + Sync {
    fn generate(
        &self,
        issuer: &str,
        account_name: &str,
    ) -> Result<GeneratedTotpEnrollment, TotpError>;

    fn otp_auth_uri(
        &self,
        issuer: &str,
        account_name: &str,
        credential: &OtpCredentialData,
    ) -> Result<String, TotpError>;
}

#[derive(Debug, Clone)]
pub struct MfaStatus {
    pub totp_enabled: bool,
    pub recovery_codes_remaining: usize,
}

#[derive(Clone)]
pub struct BeginTotpEnrollment {
    pub secret: String,
    pub otp_auth_uri: String,
    pub enrollment_token: String,
    pub recovery_codes: Vec<String>,
    pub algorithm: OtpAlgorithm,
    /// The pending enrollment cannot be confirmed after this instant.
    pub expires_at: Timestamp,
}

impl fmt::Debug for BeginTotpEnrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BeginTotpEnrollment")
            .field("secret", &"[REDACTED]")
            .field("otp_auth_uri", &"[REDACTED]")
            .field("enrollment_token", &"[REDACTED]")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .field("algorithm", &self.algorithm)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone)]
pub struct ConfirmTotpEnrollment {
    pub recovery_codes: Vec<String>,
}

impl fmt::Debug for ConfirmTotpEnrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfirmTotpEnrollment")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct RegenerateRecoveryCodes {
    pub recovery_codes: Vec<String>,
}

impl fmt::Debug for RegenerateRecoveryCodes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegenerateRecoveryCodes")
            .field(
                "recovery_codes",
                &format!("[{} redacted]", self.recovery_codes.len()),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
enum OtpAlgorithmDto {
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

#[derive(Serialize, Deserialize)]
struct OtpCredentialDto {
    secret: String,
    digits: u8,
    period: u32,
    algorithm: OtpAlgorithmDto,
    last_used_counter: Option<u64>,
}

impl From<&OtpCredentialData> for OtpCredentialDto {
    fn from(value: &OtpCredentialData) -> Self {
        Self {
            secret: value.secret.clone(),
            digits: value.digits,
            period: value.period,
            algorithm: match value.algorithm {
                OtpAlgorithm::Sha1 => OtpAlgorithmDto::Sha1,
                OtpAlgorithm::Sha256 => OtpAlgorithmDto::Sha256,
                OtpAlgorithm::Sha512 => OtpAlgorithmDto::Sha512,
            },
            last_used_counter: value.last_used_counter,
        }
    }
}

impl From<OtpCredentialDto> for OtpCredentialData {
    fn from(dto: OtpCredentialDto) -> Self {
        Self {
            secret: dto.secret,
            digits: dto.digits,
            period: dto.period,
            algorithm: match dto.algorithm {
                OtpAlgorithmDto::Sha1 => OtpAlgorithm::Sha1,
                OtpAlgorithmDto::Sha256 => OtpAlgorithm::Sha256,
                OtpAlgorithmDto::Sha512 => OtpAlgorithm::Sha512,
            },
            last_used_counter: dto.last_used_counter,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PendingTotpEnrollment {
    user_oid: Uuid,
    expires_at: Timestamp,
    credential: OtpCredentialDto,
    recovery_codes: Vec<String>,
    recovery_credentials: Vec<RecoveryCodeDto>,
}

struct OpenedTotpEnrollment {
    expires_at: Timestamp,
    credential: OtpCredentialData,
    recovery_codes: Vec<String>,
    recovery_credentials: Vec<RecoveryCodeCredentialData>,
}

pub struct MfaService {
    credential_repo: Arc<dyn UserCredentialRepository>,
    verifier: Arc<dyn TotpVerifier>,
    generator: Arc<dyn TotpEnrollmentGenerator>,
    data_protector: Arc<dyn DataProtector>,
    hasher: Arc<dyn PasswordHasher>,
    sealer: Arc<SecretSealer>,
    events: Arc<dyn EventSink>,
    notifier: Option<Arc<SecurityNotifier>>,
}

impl MfaService {
    #[must_use]
    pub fn new(
        credential_repo: Arc<dyn UserCredentialRepository>,
        verifier: Arc<dyn TotpVerifier>,
        generator: Arc<dyn TotpEnrollmentGenerator>,
        data_protector: Arc<dyn DataProtector>,
        hasher: Arc<dyn PasswordHasher>,
        sealer: Arc<SecretSealer>,
    ) -> Self {
        Self {
            credential_repo,
            verifier,
            generator,
            data_protector,
            hasher,
            sealer,
            events: Arc::new(NoopEventSink),
            notifier: None,
        }
    }

    /// Email the account a notice of each authenticator or recovery-code
    /// change.
    #[must_use]
    pub fn with_notifier(mut self, notifier: Arc<SecurityNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Attach the key event and audit sink.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    /// Record a security-relevant MFA state change. Secrets, OTP codes and
    /// recovery codes are never included.
    fn record_mfa_change(&self, event: &'static str, user_oid: UserOid, outcome: &'static str) {
        self.events
            .emit(BusinessEvent::audit(event).outcome(outcome).attribute(
                "user_oid",
                EventValue::Pseudonymized {
                    purpose: "user_oid",
                    value: Uuid::from(user_oid).to_string(),
                },
            ));
    }

    pub async fn status(&self, user_oid: UserOid) -> Result<MfaStatus, AppError> {
        let totp_enabled = self
            .credential_repo
            .count_active_by_user_oid_and_type(user_oid, CredentialType::Otp)
            .await?
            > 0;
        let recovery_codes_remaining = self
            .credential_repo
            .count_active_by_user_oid_and_type(user_oid, CredentialType::RecoveryCode)
            .await?;
        Ok(MfaStatus {
            totp_enabled,
            recovery_codes_remaining,
        })
    }

    #[tracing::instrument(skip_all, name = "mfa.enrollment.begin")]
    pub async fn begin_totp_enrollment(
        &self,
        user_oid: UserOid,
        issuer: &str,
        account_name: &str,
    ) -> Result<BeginTotpEnrollment, AppError> {
        let status = self.status(user_oid).await?;
        if status.totp_enabled {
            return Err(auth::error::TotpAlreadyEnabled.into());
        }
        let generated = self.generator.generate(issuer, account_name)?;
        let (recovery_codes, recovery_credentials) = if status.recovery_codes_remaining == 0 {
            self.generate_recovery_codes().await?
        } else {
            (Vec::new(), Vec::new())
        };
        let expires_at = Timestamp::now() + ENROLLMENT_LIFETIME;
        let pending = PendingTotpEnrollment {
            user_oid: user_oid.as_uuid(),
            expires_at,
            credential: OtpCredentialDto::from(&generated.credential),
            recovery_codes: recovery_codes.clone(),
            recovery_credentials: recovery_credentials
                .iter()
                .map(RecoveryCodeDto::from)
                .collect(),
        };
        let plaintext = to_vec(&pending).map_err(AppError::internal)?;
        let enrollment_token = self
            .data_protector
            .protect(ENROLLMENT_PURPOSE, &plaintext)
            .await?;
        self.record_mfa_change("mfa.enrollment.started", user_oid, "success");
        Ok(BeginTotpEnrollment {
            algorithm: generated.credential.algorithm,
            secret: generated.credential.secret,
            otp_auth_uri: generated.otp_auth_uri,
            enrollment_token,
            recovery_codes,
            expires_at,
        })
    }

    /// Reopen a pending enrollment so the same secret and recovery codes can
    /// be presented again, for example after a page reload.
    pub async fn resume_totp_enrollment(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
        issuer: &str,
        account_name: &str,
    ) -> Result<BeginTotpEnrollment, AppError> {
        let pending = self.open_pending(user_oid, enrollment_token).await?;
        let otp_auth_uri =
            self.generator
                .otp_auth_uri(issuer, account_name, &pending.credential)?;
        Ok(BeginTotpEnrollment {
            algorithm: pending.credential.algorithm,
            secret: pending.credential.secret,
            otp_auth_uri,
            enrollment_token: enrollment_token.to_owned(),
            recovery_codes: pending.recovery_codes,
            expires_at: pending.expires_at,
        })
    }

    async fn open_pending(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
    ) -> Result<OpenedTotpEnrollment, AppError> {
        let plaintext = self
            .data_protector
            .unprotect(ENROLLMENT_PURPOSE, enrollment_token)
            .await
            .map_err(|_| auth::error::InvalidTotpEnrollment)?;
        let pending: PendingTotpEnrollment =
            from_slice(&plaintext).map_err(|_| auth::error::InvalidTotpEnrollment)?;
        if pending.user_oid != user_oid.as_uuid() || pending.expires_at < Timestamp::now() {
            return Err(auth::error::InvalidTotpEnrollment.into());
        }
        Ok(OpenedTotpEnrollment {
            expires_at: pending.expires_at,
            credential: pending.credential.into(),
            recovery_codes: pending.recovery_codes,
            recovery_credentials: pending
                .recovery_credentials
                .into_iter()
                .map(RecoveryCodeCredentialData::from)
                .collect(),
        })
    }

    #[tracing::instrument(skip_all, name = "mfa.enrollment.confirm")]
    pub async fn confirm_totp_enrollment(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
        code: &str,
    ) -> Result<ConfirmTotpEnrollment, AppError> {
        self.confirm_pending_totp(user_oid, enrollment_token, code, None)
            .await
    }

    /// Confirm an authenticator enrolled inside the sign-in interaction
    /// `login_oid`. Existing authority is withdrawn as for any enrollment, but
    /// the interaction's own pending request survives so the sign-in that the
    /// enrollment completes can continue.
    #[tracing::instrument(skip_all, name = "mfa.enrollment.confirm")]
    pub async fn confirm_totp_enrollment_for_login(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
        code: &str,
        login_oid: LoginOid,
    ) -> Result<ConfirmTotpEnrollment, AppError> {
        self.confirm_pending_totp(user_oid, enrollment_token, code, Some(login_oid))
            .await
    }

    async fn confirm_pending_totp(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
        code: &str,
        enrolling_login: Option<LoginOid>,
    ) -> Result<ConfirmTotpEnrollment, AppError> {
        if self.status(user_oid).await?.totp_enabled {
            return Err(auth::error::TotpAlreadyEnabled.into());
        }
        let pending = self.open_pending(user_oid, enrollment_token).await?;
        let Some(counter) = self.verifier.verify(&pending.credential, code)? else {
            return Err(auth::error::InvalidOtp.with_field("code"));
        };
        let mut otp_credential = pending.credential;
        otp_credential.last_used_counter = Some(counter);
        // The seed is sealed for the credential it will be stored as, before
        // the repository's transaction starts.
        let credential_oid = UserCredentialOid::generate();
        let otp_credential = self
            .sealer
            .seal_record(credential_oid.as_uuid(), otp_credential)
            .map_err(AppError::internal)?;
        let recovery_codes = pending.recovery_codes;
        if !self
            .credential_repo
            .enable_totp_if_disabled(
                user_oid,
                credential_oid,
                otp_credential,
                pending.recovery_credentials,
                enrolling_login,
            )
            .await?
        {
            return Err(auth::error::TotpAlreadyEnabled.into());
        }
        self.record_mfa_change("mfa.enrollment.confirmed", user_oid, "success");
        notify(
            self.notifier.as_ref(),
            user_oid,
            SecurityEvent::AuthenticatorAdded(CredentialType::Otp),
        )
        .await;
        Ok(ConfirmTotpEnrollment { recovery_codes })
    }

    #[tracing::instrument(skip_all, name = "mfa.enrollment.change_algorithm")]
    pub async fn change_totp_enrollment_algorithm(
        &self,
        user_oid: UserOid,
        enrollment_token: &str,
        issuer: &str,
        account_name: &str,
        algorithm: OtpAlgorithm,
    ) -> Result<BeginTotpEnrollment, AppError> {
        if self.status(user_oid).await?.totp_enabled {
            return Err(auth::error::TotpAlreadyEnabled.into());
        }
        let mut pending = self.open_pending(user_oid, enrollment_token).await?;

        pending.credential.algorithm = algorithm;
        pending.credential.last_used_counter = None;
        let otp_auth_uri =
            self.generator
                .otp_auth_uri(issuer, account_name, &pending.credential)?;
        let repacked = PendingTotpEnrollment {
            user_oid: user_oid.as_uuid(),
            expires_at: pending.expires_at,
            credential: OtpCredentialDto::from(&pending.credential),
            recovery_codes: pending.recovery_codes.clone(),
            recovery_credentials: pending
                .recovery_credentials
                .iter()
                .map(RecoveryCodeDto::from)
                .collect(),
        };
        let plaintext = to_vec(&repacked).map_err(AppError::internal)?;
        let enrollment_token = self
            .data_protector
            .protect(ENROLLMENT_PURPOSE, &plaintext)
            .await?;

        Ok(BeginTotpEnrollment {
            algorithm: pending.credential.algorithm,
            secret: pending.credential.secret,
            otp_auth_uri,
            enrollment_token,
            recovery_codes: pending.recovery_codes,
            expires_at: pending.expires_at,
        })
    }

    #[tracing::instrument(skip_all, name = "mfa.disable")]
    pub async fn disable_totp(&self, user_oid: UserOid) -> Result<(), AppError> {
        if !self.credential_repo.disable_totp(user_oid).await? {
            return Err(auth::error::TotpNotEnabled.into());
        }
        self.record_mfa_change("mfa.disabled", user_oid, "success");
        notify(
            self.notifier.as_ref(),
            user_oid,
            SecurityEvent::AuthenticatorRemoved(CredentialType::Otp),
        )
        .await;
        Ok(())
    }

    #[tracing::instrument(skip_all, name = "mfa.recovery_codes.regenerate")]
    pub async fn regenerate_recovery_codes(
        &self,
        user_oid: UserOid,
    ) -> Result<RegenerateRecoveryCodes, AppError> {
        let (recovery_codes, recovery_credentials) = self.generate_recovery_codes().await?;
        if !self
            .credential_repo
            .replace_recovery_codes_if_mfa_enabled(user_oid, recovery_credentials)
            .await?
        {
            return Err(auth::error::MfaNotEnabled.into());
        }
        self.record_mfa_change("mfa.recovery_codes.regenerated", user_oid, "success");
        notify(
            self.notifier.as_ref(),
            user_oid,
            SecurityEvent::RecoveryCodesRegenerated,
        )
        .await;
        Ok(RegenerateRecoveryCodes { recovery_codes })
    }
}

/// Argon2id parameters for recovery codes: the OWASP minimum for Argon2id.
/// Lighter than passwords, because a sign-in may verify against every stored
/// code, but still a salted, memory-hard password hashing scheme.
const RECOVERY_CODE_HASH: HashOptions = HashOptions::argon2id(2, 19 * 1024, 1);

/// Case, dashes and whitespace a user may type around a recovery code.
fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|character| *character != '-' && !character.is_whitespace())
        .map(|character| character.to_ascii_uppercase())
        .collect()
}

/// The stored form of each code, each under its own random salt. Hashing
/// runs on the blocking pool.
pub(crate) async fn hash_recovery_codes(
    hasher: &Arc<dyn PasswordHasher>,
    codes: &[String],
) -> Result<Vec<RecoveryCodeCredentialData>, AppError> {
    let hasher = Arc::clone(hasher);
    let codes = codes
        .iter()
        .map(|code| normalize_recovery_code(code))
        .collect::<Vec<_>>();
    run_password_hashing(move || {
        codes
            .iter()
            .map(|code| {
                hasher
                    .hash(code, &RECOVERY_CODE_HASH)
                    .map(|secret| RecoveryCodeCredentialData { secret })
            })
            .collect()
    })
    .await
}

/// The first candidate whose stored code is `code` as typed (case, dashes
/// and whitespace ignored). Verification runs on the blocking pool; a stored
/// code that cannot be verified never matches.
pub(crate) async fn find_recovery_code<T: Send + 'static>(
    hasher: &Arc<dyn PasswordHasher>,
    code: &str,
    candidates: Vec<(T, RecoveryCodeCredentialData)>,
) -> Result<Option<T>, AppError> {
    let hasher = Arc::clone(hasher);
    let code = normalize_recovery_code(code);
    run_password_hashing(move || {
        Ok(candidates.into_iter().find_map(|(key, stored)| {
            matches!(
                hasher.verify(&code, &stored.secret, &RECOVERY_CODE_HASH),
                Ok(VerifyResult::Success | VerifyResult::NeedsRehash)
            )
            .then_some(key)
        }))
    })
    .await
}

fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
            let mut bytes = [0u8; RECOVERY_CODE_LENGTH];
            rng().fill(&mut bytes);
            let encoded = bytes
                .into_iter()
                .map(|byte| ALPHABET[(byte & 31) as usize] as char)
                .collect::<String>();
            format!("{}-{}", &encoded[0..4], &encoded[4..8])
        })
        .collect()
}

impl MfaService {
    /// A fresh batch of recovery codes, with the stored form of each.
    pub(crate) async fn generate_recovery_codes(
        &self,
    ) -> Result<(Vec<String>, Vec<RecoveryCodeCredentialData>), AppError> {
        let codes = new_recovery_codes();
        let credentials = hash_recovery_codes(&self.hasher, &codes).await?;
        Ok((codes, credentials))
    }
}

/// A cheap salted stand-in for Argon2 in unit tests: the stored hash is the
/// salt and the code, so tests can tell batches apart without running the KDF.
#[cfg(test)]
pub(crate) mod test_hasher {
    use super::{
        HashOptions, PasswordHasher, RecoveryCodeCredentialData, VerifyResult,
        normalize_recovery_code,
    };
    use crate::{
        authentication::password::PasswordHashError,
        user::{Argon2Password, Password},
    };

    pub(crate) struct SaltedHasher;

    impl PasswordHasher for SaltedHasher {
        fn hash(
            &self,
            password: &str,
            options: &HashOptions,
        ) -> Result<Password, PasswordHashError> {
            let HashOptions::Argon2(options) = options;
            let salt = uuid::Uuid::new_v4().simple().to_string();
            Ok(Password::Argon2(Argon2Password {
                hash: format!("{salt}:{password}"),
                salt,
                options: options.clone(),
            }))
        }

        fn verify(
            &self,
            password: &str,
            stored: &Password,
            _options: &HashOptions,
        ) -> Result<VerifyResult, PasswordHashError> {
            let Password::Argon2(stored) = stored;
            Ok(if stored.hash == format!("{}:{password}", stored.salt) {
                VerifyResult::Success
            } else {
                VerifyResult::Failure
            })
        }
    }

    /// A stored code fixture identified by `label`.
    pub(crate) fn stored(label: &str) -> RecoveryCodeCredentialData {
        let HashOptions::Argon2(options) = super::RECOVERY_CODE_HASH;
        RecoveryCodeCredentialData {
            secret: Password::Argon2(Argon2Password {
                hash: label.to_owned(),
                salt: "test-salt".to_owned(),
                options,
            }),
        }
    }

    /// Whether `stored` came from `code` under [`SaltedHasher`].
    pub(crate) fn recovery_code_matches(code: &str, stored: &RecoveryCodeCredentialData) -> bool {
        matches!(
            SaltedHasher.verify(
                &normalize_recovery_code(code),
                &stored.secret,
                &super::RECOVERY_CODE_HASH
            ),
            Ok(VerifyResult::Success)
        )
    }
}

#[cfg(test)]
mod tests {
    mod recovery;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use identity_domain::secret::{Sealed, SecretRef, held};
    use identity_domain::{authentication::LoginOid, key::DataProtectionError};

    use super::{
        GeneratedTotpEnrollment, MfaService, TotpEnrollmentGenerator, find_recovery_code,
        hash_recovery_codes, new_recovery_codes,
        test_hasher::{SaltedHasher, recovery_code_matches},
    };
    use crate::authentication::password::PasswordHasher;
    use crate::{
        authentication::totp::{TotpError, TotpVerifier},
        data_protection::DataProtector,
        user::{
            CredentialData, CredentialType, OtpAlgorithm, OtpCredentialData, Password,
            RecoveryCodeCredentialData, UserCredential, UserCredentialOid, UserOid,
        },
    };
    use identity_domain::user::repository::{
        UserCredentialRepository, UserCredentialRepositoryError,
    };

    fn salted() -> Arc<dyn PasswordHasher> {
        Arc::new(SaltedHasher)
    }

    #[tokio::test]
    async fn recovery_code_matching_ignores_case_and_separators() {
        let hasher = salted();
        let stored = hash_recovery_codes(&hasher, &["ABCD-EFGH".to_owned()])
            .await
            .unwrap();
        let candidates = || vec![((), stored[0].clone())];

        for typed in ["abcd efgh", "ABCDEFGH", "ABCD-EFGH"] {
            assert!(
                find_recovery_code(&hasher, typed, candidates())
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert!(
            find_recovery_code(&hasher, "ABCD-EFGJ", candidates())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_same_code_is_stored_differently_each_time() {
        let hasher = salted();
        let codes = ["ABCD-EFGH".to_owned(), "ABCD-EFGH".to_owned()];
        let stored = hash_recovery_codes(&hasher, &codes).await.unwrap();

        assert!(!stored[0].is_same_stored_code(&stored[1]));
        assert!(recovery_code_matches("ABCD-EFGH", &stored[0]));
        assert!(recovery_code_matches("ABCD-EFGH", &stored[1]));
    }

    #[test]
    fn generated_recovery_codes_have_eight_characters() {
        let codes = new_recovery_codes();

        assert_eq!(codes.len(), 10);
        assert!(codes.iter().all(|code| {
            code.len() == 9
                && code.as_bytes()[4] == b'-'
                && code.chars().filter(char::is_ascii_alphanumeric).count() == 8
        }));
    }

    struct TestGenerator;

    impl TotpEnrollmentGenerator for TestGenerator {
        fn generate(
            &self,
            _issuer: &str,
            _account_name: &str,
        ) -> Result<GeneratedTotpEnrollment, TotpError> {
            Ok(GeneratedTotpEnrollment {
                credential: OtpCredentialData {
                    secret: "JBSWY3DPEHPK3PXP".to_owned(),
                    digits: 6,
                    period: 30,
                    algorithm: OtpAlgorithm::Sha256,
                    last_used_counter: None,
                },
                otp_auth_uri: "otpauth://totp/example".to_owned(),
            })
        }

        fn otp_auth_uri(
            &self,
            _issuer: &str,
            _account_name: &str,
            credential: &OtpCredentialData,
        ) -> Result<String, TotpError> {
            Ok(format!(
                "otpauth://totp/example?algorithm={}",
                credential.algorithm
            ))
        }
    }

    struct AlwaysValid;

    impl TotpVerifier for AlwaysValid {
        fn verify(
            &self,
            _otp_data: &OtpCredentialData,
            _code: &str,
        ) -> Result<Option<u64>, TotpError> {
            Ok(Some(42))
        }
    }

    struct TestProtector;

    #[async_trait]
    impl DataProtector for TestProtector {
        async fn protect(
            &self,
            _purpose: &str,
            plaintext: &[u8],
        ) -> Result<String, DataProtectionError> {
            Ok(STANDARD.encode(plaintext))
        }

        async fn unprotect(
            &self,
            _purpose: &str,
            token: &str,
        ) -> Result<Vec<u8>, DataProtectionError> {
            STANDARD
                .decode(token)
                .map_err(|_| DataProtectionError::InvalidProtectedPayload)
        }
    }

    #[derive(Default)]
    struct TestCredentialRepo {
        credentials: Mutex<Vec<UserCredential>>,
    }

    #[async_trait]
    impl UserCredentialRepository for TestCredentialRepo {
        async fn find_by_user_oid_and_type(
            &self,
            _user_oid: UserOid,
            credential_type: CredentialType,
        ) -> Result<Vec<UserCredential>, UserCredentialRepositoryError> {
            Ok(self
                .credentials
                .lock()
                .unwrap()
                .iter()
                .filter(|credential| credential.r#type == credential_type)
                .cloned()
                .collect())
        }

        async fn update_password_by_oid(
            &self,
            _credential_oid: UserCredentialOid,
            _expected: &Password,
            _password: &Password,
        ) -> Result<(), UserCredentialRepositoryError> {
            Ok(())
        }

        async fn consume_totp_counter(
            &self,
            _credential_oid: UserCredentialOid,
            _seed: SecretRef,
            _counter: u64,
        ) -> Result<bool, UserCredentialRepositoryError> {
            Ok(true)
        }

        async fn enable_totp_if_disabled(
            &self,
            _user_oid: UserOid,
            credential_oid: UserCredentialOid,
            otp: Sealed<OtpCredentialData>,
            recovery_codes: Vec<RecoveryCodeCredentialData>,
            _enrolling_login: Option<LoginOid>,
        ) -> Result<bool, UserCredentialRepositoryError> {
            let mut credentials = self.credentials.lock().unwrap();
            if credentials
                .iter()
                .any(|credential| credential.r#type == CredentialType::Otp)
            {
                return Ok(false);
            }
            let existing: Vec<_> = credentials
                .iter()
                .filter(|c| c.r#type == CredentialType::RecoveryCode)
                .collect();
            if existing.is_empty() && recovery_codes.is_empty() {
                return Err(UserCredentialRepositoryError::InvalidMfaEnrollment);
            }
            let recovery_codes = if existing.is_empty() {
                recovery_codes
            } else {
                Vec::new()
            };
            credentials.push(UserCredential {
                oid: credential_oid,
                r#type: CredentialType::Otp,
                data: CredentialData::Otp(held(otp)),
            });
            credentials.extend(recovery_codes.into_iter().map(|data| UserCredential {
                oid: UserCredentialOid::generate(),
                r#type: CredentialType::RecoveryCode,
                data: CredentialData::RecoveryCode(data),
            }));
            Ok(true)
        }

        async fn disable_totp(
            &self,
            _user_oid: UserOid,
        ) -> Result<bool, UserCredentialRepositoryError> {
            let mut credentials = self.credentials.lock().unwrap();
            let removed = credentials.iter().any(|c| c.r#type == CredentialType::Otp);
            credentials.retain(|c| c.r#type != CredentialType::Otp);
            if !credentials
                .iter()
                .any(|c| matches!(c.r#type, CredentialType::Otp | CredentialType::Passkey))
            {
                credentials.retain(|c| c.r#type != CredentialType::RecoveryCode);
            }
            Ok(removed)
        }

        async fn replace_recovery_codes_if_mfa_enabled(
            &self,
            _user_oid: UserOid,
            recovery_codes: Vec<RecoveryCodeCredentialData>,
        ) -> Result<bool, UserCredentialRepositoryError> {
            let mut credentials = self.credentials.lock().unwrap();
            if !credentials.iter().any(|credential| {
                matches!(
                    credential.r#type,
                    CredentialType::Otp | CredentialType::Passkey
                )
            }) {
                return Ok(false);
            }
            credentials.retain(|credential| credential.r#type != CredentialType::RecoveryCode);
            credentials.extend(recovery_codes.into_iter().map(|data| UserCredential {
                oid: UserCredentialOid::generate(),
                r#type: CredentialType::RecoveryCode,
                data: CredentialData::RecoveryCode(data),
            }));
            Ok(true)
        }

        async fn consume_recovery_code_by_oid(
            &self,
            credential_oid: UserCredentialOid,
        ) -> Result<bool, UserCredentialRepositoryError> {
            let mut credentials = self.credentials.lock().unwrap();
            let before = credentials.len();
            credentials.retain(|credential| credential.oid != credential_oid);
            Ok(credentials.len() + 1 == before)
        }
    }

    #[tokio::test]
    async fn confirmation_persists_the_pre_generated_recovery_codes() {
        let repo = Arc::new(TestCredentialRepo::default());
        let service = MfaService::new(
            repo.clone(),
            Arc::new(AlwaysValid),
            Arc::new(TestGenerator),
            Arc::new(TestProtector),
            Arc::new(SaltedHasher),
            crate::secret::testing::test_sealer(),
        );
        let user_oid = UserOid::generate();
        let enrollment = service
            .begin_totp_enrollment(user_oid, "example.com", "user@example.com")
            .await
            .unwrap();
        let confirmed = service
            .confirm_totp_enrollment(user_oid, &enrollment.enrollment_token, "123456")
            .await
            .unwrap();

        assert_eq!(enrollment.recovery_codes.len(), 10);
        assert_eq!(confirmed.recovery_codes, enrollment.recovery_codes);
        assert!(service.status(user_oid).await.unwrap().totp_enabled);
        assert_eq!(
            service
                .status(user_oid)
                .await
                .unwrap()
                .recovery_codes_remaining,
            10
        );
        let stored = repo.credentials.lock().unwrap();
        assert!(stored.iter().any(|credential| matches!(
            &credential.data,
            CredentialData::Otp(data) if data.last_used_counter == Some(42)
        )));
        assert!(stored.iter().all(|credential| {
            match &credential.data {
                CredentialData::RecoveryCode(data) => enrollment
                    .recovery_codes
                    .iter()
                    .any(|code| recovery_code_matches(code, data)),
                _ => true,
            }
        }));
    }

    #[tokio::test]
    async fn changing_enrollment_algorithm_reuses_secret_and_recovery_codes() {
        let repo = Arc::new(TestCredentialRepo::default());
        let service = MfaService::new(
            repo,
            Arc::new(AlwaysValid),
            Arc::new(TestGenerator),
            Arc::new(TestProtector),
            Arc::new(SaltedHasher),
            crate::secret::testing::test_sealer(),
        );
        let user_oid = UserOid::generate();
        let enrollment = service
            .begin_totp_enrollment(user_oid, "example.com", "user@example.com")
            .await
            .unwrap();

        let compatible = service
            .change_totp_enrollment_algorithm(
                user_oid,
                &enrollment.enrollment_token,
                "example.com",
                "user@example.com",
                OtpAlgorithm::Sha1,
            )
            .await
            .unwrap();

        assert_eq!(compatible.secret, enrollment.secret);
        assert_eq!(compatible.recovery_codes, enrollment.recovery_codes);
        assert!(compatible.otp_auth_uri.contains("algorithm=SHA1"));
    }

    #[tokio::test]
    async fn regenerating_recovery_codes_replaces_only_the_recovery_credentials() {
        let repo = Arc::new(TestCredentialRepo::default());
        let service = MfaService::new(
            repo.clone(),
            Arc::new(AlwaysValid),
            Arc::new(TestGenerator),
            Arc::new(TestProtector),
            Arc::new(SaltedHasher),
            crate::secret::testing::test_sealer(),
        );
        let user_oid = UserOid::generate();
        let enrollment = service
            .begin_totp_enrollment(user_oid, "example.com", "user@example.com")
            .await
            .unwrap();
        service
            .confirm_totp_enrollment(user_oid, &enrollment.enrollment_token, "123456")
            .await
            .unwrap();

        let regenerated = service.regenerate_recovery_codes(user_oid).await.unwrap();

        assert_eq!(regenerated.recovery_codes.len(), 10);
        assert_ne!(regenerated.recovery_codes, enrollment.recovery_codes);
        let status = service.status(user_oid).await.unwrap();
        assert!(status.totp_enabled);
        assert_eq!(status.recovery_codes_remaining, 10);
        let stored = repo.credentials.lock().unwrap();
        assert_eq!(
            stored
                .iter()
                .filter(|credential| credential.r#type == CredentialType::Otp)
                .count(),
            1
        );
        assert!(stored.iter().all(|credential| {
            match &credential.data {
                CredentialData::RecoveryCode(data) => enrollment
                    .recovery_codes
                    .iter()
                    .all(|code| !recovery_code_matches(code, data)),
                _ => true,
            }
        }));
    }

    #[test]
    fn debug_redacts_mfa_enrollment_and_recovery_secrets() {
        let begin = super::BeginTotpEnrollment {
            secret: "JBSWY3DPEHPK3PXP".to_owned(),
            otp_auth_uri: "otpauth://totp/Identity:alice?secret=JBSWY3DPEHPK3PXP".to_owned(),
            enrollment_token: "sealed-enrollment-token".to_owned(),
            recovery_codes: vec!["CODE-1111".to_owned()],
            algorithm: OtpAlgorithm::Sha256,
            expires_at: jiff::Timestamp::now(),
        };
        let confirm = super::ConfirmTotpEnrollment {
            recovery_codes: vec!["CODE-2222".to_owned()],
        };
        let regen = super::RegenerateRecoveryCodes {
            recovery_codes: vec!["CODE-3333".to_owned()],
        };
        let begin_debug = format!("{begin:?}");
        assert!(!begin_debug.contains("JBSWY3DPEHPK3PXP"));
        assert!(!begin_debug.contains("sealed-enrollment-token"));
        assert!(!begin_debug.contains("CODE-1111"));
        assert!(!format!("{confirm:?}").contains("CODE-2222"));
        assert!(!format!("{regen:?}").contains("CODE-3333"));
    }
}
