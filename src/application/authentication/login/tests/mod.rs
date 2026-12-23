use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use identity_domain::{
    audit::AuditFailureReason,
    authentication::{
        AMR_MFA, AMR_OTP, AMR_PASSWORD, AuthenticationContextClass, LoginFailureReason,
        LoginStatus, SessionStatus,
        model::{ActiveSession, Login, LoginOid, Session, SessionOid},
        repository::{
            CreateSessionInput, LoginRepository, LoginRepositoryError, SessionPage,
            SessionPageDirection, SessionRepository, SessionRepositoryError, SessionSortKey,
        },
    },
    user::{
        User, UserOid,
        repository::{UserRepository, UserRepositoryError},
    },
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::{ChallengeOutcome, LoginService, LoginSettings, SessionContext};
use crate::{
    application::error::{AppError, code::AppErrorCode, codes::auth::AuthErrorCode},
    authentication::{
        password::{HashOptions, PasswordHashError, PasswordHasher, VerifyResult},
        settings::PasswordSettings,
        totp::{TotpError, TotpVerifier},
    },
    email::settings::EmailRuntimeSettings,
    openid_connect::tests::fixtures::mocks::session::MockSessionRepository,
    secret::testing::{stored, test_sealer},
    setting::Setting,
    user::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, CredentialData,
        CredentialType, OtpAlgorithm, OtpCredentialData, Password, RecoveryCodeCredentialData,
        UserCredential, UserCredentialOid, UserOid as UserUserOid,
    },
};
use identity_domain::user::repository::{
    PasswordReplacement, PasswordReplacementKind, UserCredentialRepository,
    UserCredentialRepositoryError, UserIdentifierUpdate, UserProfilePatch,
};

fn fixed_hash_options(options: HashOptions) -> LoginSettings {
    LoginSettings {
        password: Setting::fixed(PasswordSettings {
            hash_options: options,
            ..PasswordSettings::default()
        }),
        ..LoginSettings::default()
    }
}

struct AlwaysInvalidTotp;

impl TotpVerifier for AlwaysInvalidTotp {
    fn verify(&self, _otp_data: &OtpCredentialData, _code: &str) -> Result<Option<u64>, TotpError> {
        Ok(None)
    }
}

/// Accepts any one-time code, so a test can complete a second factor.
struct AcceptingTotp;

impl TotpVerifier for AcceptingTotp {
    fn verify(&self, _otp_data: &OtpCredentialData, _code: &str) -> Result<Option<u64>, TotpError> {
        Ok(Some(1))
    }
}

struct StubPasswordHasher;

struct TestSignInHasher;

impl PasswordHasher for TestSignInHasher {
    fn hash(&self, password: &str, options: &HashOptions) -> Result<Password, PasswordHashError> {
        StubPasswordHasher.hash(password, options)
    }

    fn verify(
        &self,
        password: &str,
        _stored: &Password,
        _options: &HashOptions,
    ) -> Result<VerifyResult, PasswordHashError> {
        Ok(if password == "correct-password" {
            VerifyResult::Success
        } else {
            VerifyResult::Failure
        })
    }
}

/// Minimal hasher for tests that change a password: it records the
/// password instead of running the (deliberately expensive) KDF.
struct RecordingPasswordHasher;

impl PasswordHasher for RecordingPasswordHasher {
    fn hash(&self, password: &str, options: &HashOptions) -> Result<Password, PasswordHashError> {
        let HashOptions::Argon2(argon2) = options;

        Ok(Password::Argon2(Argon2Password {
            hash: password.to_owned(),
            salt: "test-salt".to_owned(),
            options: argon2.clone(),
        }))
    }

    fn verify(
        &self,
        _password: &str,
        _stored: &Password,
        _options: &HashOptions,
    ) -> Result<VerifyResult, PasswordHashError> {
        Ok(VerifyResult::Failure)
    }
}

impl PasswordHasher for StubPasswordHasher {
    fn hash(&self, _password: &str, _options: &HashOptions) -> Result<Password, PasswordHashError> {
        Err(PasswordHashError::HashFailed(
            "not used in OTP tests".to_owned(),
        ))
    }

    fn verify(
        &self,
        _password: &str,
        _stored: &Password,
        _options: &HashOptions,
    ) -> Result<VerifyResult, PasswordHashError> {
        Err(PasswordHashError::HashFailed(
            "not used in OTP tests".to_owned(),
        ))
    }
}

fn test_user() -> User {
    User {
        oid: UserOid::generate(),
        version: Uuid::new_v4(),
        email: "user@example.com".to_owned(),
        email_normalized: "user@example.com".to_owned(),
        name: "user".to_owned(),
        name_normalized: "user".to_owned(),
        given_name: None,
        family_name: None,
        middle_name: None,
        nickname: None,
        profile: None,
        picture: None,
        website: None,
        gender: None,
        birthdate: None,
        zoneinfo: None,
        locale: None,
        theme: None,
        preferred_mfa_method: Default::default(),
        email_verified: true,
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

fn test_login(user_oid: UserOid, failed_attempts: i32) -> Login {
    Login {
        oid: LoginOid::generate(),
        client_oid: Uuid::new_v4(),
        client_authorization_oid: identity_domain::oauth_grant::ClientAuthorizationOid::generate(),
        session_oid: None,
        user_oid: Some(user_oid),
        status: LoginStatus::MFA_REQUIRED,
        failed_attempts,
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_mins(5),
        acr: None,
        submitted_identifier: None,
        requested_acr_values: Vec::new(),
        amr: Vec::new(),
    }
}

fn otp_service(login_repo: Arc<TestLoginRepo>, user: User) -> (LoginService, Arc<Mutex<User>>) {
    let user = Arc::new(Mutex::new(user));
    let service = LoginService::new(
        Arc::new(TestUserRepo {
            user: Arc::clone(&user),
        }),
        Arc::new(TestCredentialRepo::new(vec![otp_credential(
            OtpCredentialData {
                secret: "secret".to_owned(),
                digits: 6,
                period: 30,
                algorithm: OtpAlgorithm::Sha1,
                last_used_counter: None,
            },
        )])),
        Arc::new(TestSessionRepo),
        login_repo,
        Arc::new(StubPasswordHasher),
        Arc::new(AlwaysInvalidTotp),
        test_sealer(),
        fixed_hash_options(HashOptions::Argon2(Argon2Options {
            variant: Argon2Variant::Argon2id,
            version: Argon2Version::Argon2013,
            time_cost: 3,
            memory_cost: 65_536,
            parallelism: 4,
        })),
    );
    (service, user)
}

fn assert_error_code(error: AppError, expected: AuthErrorCode) {
    assert_eq!(error.code(), expected.code());
}

fn browser_session(user_oid: UserOid) -> ActiveSession {
    let now = Timestamp::now();
    ActiveSession {
        session_oid: SessionOid::generate(),
        user_oid,
        user_name: "user".to_owned(),
        user_email: "user@example.com".to_owned(),
        user_picture: None,
        last_active_at: Some(now),
        expires_at: Some(now + SignedDuration::from_hours(1)),
        created_at: now - SignedDuration::from_hours(24 * 6),
        authenticated_at: now - SignedDuration::from_hours(24 * 6),
        acr: Some(AuthenticationContextClass::SingleFactor),
        amr: vec![AMR_PASSWORD.to_owned()],
    }
}

fn sign_in_service(user: User, logins: Vec<Login>, mfa: bool) -> LoginService {
    let login_repo = Arc::new(TestLoginRepo {
        state: Arc::new(Mutex::new(TestLoginRepoState {
            logins,
            ..Default::default()
        })),
    });
    let (mut service, _) = otp_service(login_repo, user);
    service.credential_repo = Arc::new(TestCredentialRepo::new(sign_in_credentials(mfa)));
    service.password_hasher = Arc::new(TestSignInHasher);
    service
}

/// A TOTP credential holding `otp`, its seed sealed as storage holds it.
pub(super) fn otp_credential(otp: OtpCredentialData) -> UserCredential {
    let oid = UserCredentialOid::generate();
    UserCredential {
        oid,
        r#type: CredentialType::Otp,
        data: CredentialData::Otp(stored(&test_sealer(), oid.as_uuid(), otp)),
    }
}

/// A password credential, plus a TOTP authenticator when `mfa` is set.
fn sign_in_credentials(mfa: bool) -> Vec<UserCredential> {
    let mut credentials = if mfa {
        vec![otp_credential(OtpCredentialData {
            secret: "secret".to_owned(),
            digits: 6,
            period: 30,
            algorithm: OtpAlgorithm::Sha1,
            last_used_counter: None,
        })]
    } else {
        Vec::new()
    };
    credentials.push(UserCredential {
        oid: UserCredentialOid::generate(),
        r#type: CredentialType::Password,
        data: CredentialData::Password(Password::Argon2(Argon2Password {
            hash: "stored-hash".to_owned(),
            salt: "stored-salt".to_owned(),
            options: Argon2Options {
                variant: Argon2Variant::Argon2id,
                version: Argon2Version::Argon2013,
                time_cost: 3,
                memory_cost: 65_536,
                parallelism: 4,
            },
        })),
    });
    credentials
}

mod attempts;
mod concealment;
mod email;
mod enrollment;
mod passkey;
mod password_change;
mod password_policy;
mod password_reset;
mod priority;
mod reauthentication;
mod recovery_code;
mod registration;
mod sessions;

mod repositories;
use repositories::{
    TestCredentialRepo, TestLoginRepo, TestLoginRepoState, TestSessionRepo, TestUserRepo,
    UNKNOWN_IDENTIFIER,
};
