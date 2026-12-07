use crate::{
    authentication::passkey::{
        CeremonyState, PasskeyAuthenticator, PasskeyCeremony, PasskeyChallengeOptions,
        PasskeyService, VerifiedPasskey, WebAuthnClientResponse, WebAuthnPublicKeyOptions,
    },
    error::{AppError, code::AppErrorCode as _, codes::auth},
    user::{
        CredentialData, CredentialType, MAX_PASSKEYS_PER_USER, OpaquePasskeyKey, OtpCredentialData,
        PasskeyCredentialId, PasskeyName, PasskeyOid, PasskeyRecord, PasskeySummary, Password,
        RecoveryCodeCredentialData, UserCredential, UserCredentialOid, UserOid,
    },
};
use async_trait::async_trait;
use identity_domain::{
    authentication::{
        AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod, ChallengeOid,
        ChallengePayload, ChallengePurpose, ChallengeRepository, ChallengeRepositoryError,
        DeliveryChallengeAdmission, DeliveryChallengeContext, DeliveryChallengeRequest,
        DeliveryChallengeStatus, EmailVerification, EmailVerificationAdmission,
        EmailVerificationOutcome, EmailVerificationRequest, InvitationAcceptance, LoginOid,
        NewAccount, RegistrationOutcome,
    },
    user::{
        User, UserInvitationStatus,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    },
};
use jiff::Timestamp;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

type Challenge = (ChallengeContext, ChallengePayload, Timestamp);

#[derive(Default)]
struct MemoryRepo {
    keys: Mutex<HashMap<UserOid, Vec<PasskeyRecord>>>,
    challenges: Mutex<HashMap<ChallengeOid, Challenge>>,
    registration_recovery_codes: Mutex<Vec<RecoveryCodeCredentialData>>,
}

#[async_trait]
impl UserCredentialRepository for MemoryRepo {
    async fn find_by_user_oid_and_type(
        &self,
        _user_oid: UserOid,
        _credential_type: CredentialType,
    ) -> Result<Vec<UserCredential>, UserCredentialRepositoryError> {
        Ok(Vec::new())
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
        _counter: u64,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(true)
    }

    async fn replace_by_user_oid(
        &self,
        _user_oid: UserOid,
        _replacements: Vec<(CredentialType, Vec<CredentialData>)>,
    ) -> Result<(), UserCredentialRepositoryError> {
        Ok(())
    }

    async fn enable_totp_if_disabled(
        &self,
        _user_oid: UserOid,
        _otp: OtpCredentialData,
        _recovery_codes: Vec<RecoveryCodeCredentialData>,
        _enrolling_login: Option<identity_domain::authentication::LoginOid>,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(true)
    }

    async fn disable_totp(
        &self,
        _user_oid: UserOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(false)
    }

    async fn replace_recovery_codes_if_mfa_enabled(
        &self,
        _user_oid: UserOid,
        _recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(false)
    }

    async fn consume_recovery_code_by_oid(
        &self,
        _credential_oid: UserCredentialOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(false)
    }

    async fn list_passkey_summaries(
        &self,
        user: UserOid,
    ) -> Result<Vec<PasskeySummary>, UserCredentialRepositoryError> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .get(&user)
            .map(|records| records.iter().map(|r| r.summary.clone()).collect())
            .unwrap_or_default())
    }

    async fn list_passkey_records(
        &self,
        user: UserOid,
    ) -> Result<Vec<PasskeyRecord>, UserCredentialRepositoryError> {
        Ok(self
            .keys
            .lock()
            .unwrap()
            .get(&user)
            .cloned()
            .unwrap_or_default())
    }

    async fn insert_passkey(
        &self,
        user: UserOid,
        record: PasskeyRecord,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        _enrolling_login: Option<identity_domain::authentication::LoginOid>,
    ) -> Result<(), UserCredentialRepositoryError> {
        let mut keys = self.keys.lock().unwrap();
        if keys
            .values()
            .flatten()
            .any(|existing| existing.summary.credential_id == record.summary.credential_id)
        {
            return Err(UserCredentialRepositoryError::ReplaceFailed(Box::new(
                std::io::Error::other("duplicate credential id"),
            )));
        }
        let owned = keys.entry(user).or_default();
        if owned.len() >= MAX_PASSKEYS_PER_USER {
            return Err(UserCredentialRepositoryError::PasskeyLimitReached {
                max: MAX_PASSKEYS_PER_USER,
            });
        }
        owned.push(record);
        *self.registration_recovery_codes.lock().unwrap() = recovery_codes;
        Ok(())
    }

    async fn update_passkey(
        &self,
        user: UserOid,
        before: &PasskeyRecord,
        after: &PasskeyRecord,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let mut keys = self.keys.lock().unwrap();
        let Some(key) = keys.get_mut(&user).and_then(|keys| {
            keys.iter_mut()
                .find(|key| key.summary.oid == before.summary.oid)
        }) else {
            return Ok(false);
        };
        if key != before {
            return Ok(false);
        }
        *key = after.clone();
        Ok(true)
    }

    async fn delete_passkey(
        &self,
        user: UserOid,
        id: PasskeyOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let mut keys = self.keys.lock().unwrap();
        let keys = keys.entry(user).or_default();
        let len = keys.len();
        keys.retain(|key| key.summary.oid != id);
        Ok(keys.len() != len)
    }
}

#[async_trait]
impl ChallengeRepository for MemoryRepo {
    async fn store(
        &self,
        context: ChallengeContext,
        challenge: AuthenticationChallenge,
    ) -> Result<(), ChallengeRepositoryError> {
        self.challenges.lock().unwrap().insert(
            challenge.oid,
            (context, challenge.payload, challenge.expires_at),
        );
        Ok(())
    }
    async fn admit_delivery(
        &self,
        _context: DeliveryChallengeContext,
        _request: DeliveryChallengeRequest,
        _email: Option<identity_domain::email::OutboundEmail>,
    ) -> Result<DeliveryChallengeAdmission, ChallengeRepositoryError> {
        Ok(DeliveryChallengeAdmission::InvalidState)
    }
    async fn delivery_status(
        &self,
        _binding: ChallengeBinding,
        _method: ChallengeMethod,
        _purpose: ChallengePurpose,
    ) -> Result<Option<DeliveryChallengeStatus>, ChallengeRepositoryError> {
        Ok(None)
    }
    async fn take(
        &self,
        context: ChallengeContext,
        oid: ChallengeOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        let mut challenges = self.challenges.lock().unwrap();
        Ok(
            if challenges
                .get(&oid)
                .is_some_and(|item| item.0 == context && item.2 > Timestamp::now())
            {
                challenges.remove(&oid).map(|item| AuthenticationChallenge {
                    oid,
                    payload: item.1,
                    expires_at: item.2,
                })
            } else {
                None
            },
        )
    }

    async fn latest(
        &self,
        context: ChallengeContext,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        let challenges = self.challenges.lock().unwrap();
        Ok(challenges
            .iter()
            .filter(|(_, item)| item.0 == context && item.2 > Timestamp::now())
            .max_by_key(|(_, item)| item.2)
            .map(|(oid, item)| AuthenticationChallenge {
                oid: *oid,
                payload: item.1.clone(),
                expires_at: item.2,
            }))
    }

    async fn admit_email_verification(
        &self,
        _request: EmailVerificationRequest,
    ) -> Result<EmailVerificationAdmission, ChallengeRepositoryError> {
        unreachable!("unused in passkey tests")
    }

    async fn pending_email_verification(
        &self,
        _user_oid: UserOid,
        _now: Timestamp,
    ) -> Result<Option<EmailVerification>, ChallengeRepositoryError> {
        Ok(None)
    }

    async fn cancel_email_verification(
        &self,
        _user_oid: UserOid,
    ) -> Result<bool, ChallengeRepositoryError> {
        Ok(false)
    }

    async fn confirm_email_verification(
        &self,
        _token_digest: &str,
        _now: Timestamp,
    ) -> Result<EmailVerificationOutcome, ChallengeRepositoryError> {
        Ok(EmailVerificationOutcome::Invalid)
    }

    async fn find_invitation_for_user(
        &self,
        _user_oid: UserOid,
    ) -> Result<Option<UserInvitationStatus>, ChallengeRepositoryError> {
        Ok(None)
    }

    async fn find_invitation_by_token(
        &self,
        _token_digest: &str,
        _now: Timestamp,
    ) -> Result<Option<User>, ChallengeRepositoryError> {
        Ok(None)
    }

    async fn accept_invitation(
        &self,
        _token_digest: &str,
        _password: &Password,
        _now: Timestamp,
    ) -> Result<InvitationAcceptance, ChallengeRepositoryError> {
        Ok(InvitationAcceptance::Invalid)
    }

    async fn registration_email_exists(
        &self,
        _email_normalized: &str,
    ) -> Result<bool, ChallengeRepositoryError> {
        Ok(false)
    }

    async fn latest_registration(
        &self,
        _login_oid: LoginOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        Ok(None)
    }

    async fn complete_registration(
        &self,
        _account: NewAccount,
    ) -> Result<RegistrationOutcome, ChallengeRepositoryError> {
        unreachable!("unused in passkey tests")
    }
}

struct FakeAuthenticator;
impl PasskeyAuthenticator for FakeAuthenticator {
    fn start_registration(
        &self,
        _: UserOid,
        _: &str,
        _: &[PasskeyCredentialId],
    ) -> Result<PasskeyCeremony, AppError> {
        Ok(PasskeyCeremony {
            public_key: WebAuthnPublicKeyOptions::new("{}"),
            state: CeremonyState::new(b"{}".as_slice()),
        })
    }
    fn finish_registration(
        &self,
        _: CeremonyState,
        _: WebAuthnClientResponse,
    ) -> Result<VerifiedPasskey, AppError> {
        Ok(VerifiedPasskey {
            credential_id: PasskeyCredentialId::new("test-key").unwrap(),
            key: OpaquePasskeyKey::new(b"{}".as_slice()),
            user_verified: true,
        })
    }
    fn start_authentication(&self, _: &[PasskeyRecord]) -> Result<PasskeyCeremony, AppError> {
        Ok(PasskeyCeremony {
            public_key: WebAuthnPublicKeyOptions::new("{}"),
            state: CeremonyState::new(b"{}".as_slice()),
        })
    }
    fn finish_authentication(
        &self,
        _: CeremonyState,
        credential: WebAuthnClientResponse,
        _: &[PasskeyRecord],
    ) -> Result<VerifiedPasskey, AppError> {
        let credential: Value = serde_json::from_str(credential.as_str()).unwrap();
        if credential["outage"] == true {
            return Err(AppError::invariant("passkey.test.outage"));
        }
        Ok(VerifiedPasskey {
            credential_id: PasskeyCredentialId::new("test-key").unwrap(),
            key: OpaquePasskeyKey::new(b"{}".as_slice()),
            user_verified: credential["uv"] == true,
        })
    }
}

/// A passkey service for a user without passkeys, and the assertion signer.
pub(in crate::authentication) fn passkeys_without_keys() -> (
    Arc<PasskeyService>,
    impl Fn(&PasskeyChallengeOptions) -> String,
) {
    let repo = Arc::new(MemoryRepo::default());
    let service = Arc::new(PasskeyService::new(
        repo.clone(),
        repo,
        Arc::new(FakeAuthenticator),
    ));
    (service, |options| {
        json!({"challenge_id": identity_domain::global_id::encode::<identity_domain::global_id::kind::PasskeyChallenge>(options.challenge_id), "credential": {"uv": true}}).to_string()
    })
}

pub(in crate::authentication) async fn enrolled_passkey(
    user: UserOid,
) -> (
    Arc<PasskeyService>,
    impl Fn(&PasskeyChallengeOptions) -> String,
) {
    let repo = Arc::new(MemoryRepo::default());
    repo.insert_passkey(
        user,
        PasskeyRecord {
            summary: PasskeySummary {
                oid: PasskeyOid::generate(),
                credential_id: PasskeyCredentialId::new("test-key").unwrap(),
                name: PasskeyName::new("Laptop").unwrap(),
            },
            key: OpaquePasskeyKey::new(b"{}".as_slice()),
        },
        Vec::new(),
        None,
    )
    .await
    .unwrap();
    let service = Arc::new(PasskeyService::new(
        repo.clone(),
        repo,
        Arc::new(FakeAuthenticator),
    ));
    (service, |options| {
        json!({"challenge_id": identity_domain::global_id::encode::<identity_domain::global_id::kind::PasskeyChallenge>(options.challenge_id), "credential": {"uv": true}}).to_string()
    })
}

#[tokio::test]
async fn requires_user_verification_and_consumes_failed_assertions() {
    let user = UserOid::generate();
    let login = identity_domain::authentication::LoginOid::generate();
    let (service, _) = enrolled_passkey(user).await;
    let options = service.begin_authentication(user, login).await.unwrap();
    assert!(
        service
            .authenticate(
                user,
                login,
                &json!({"challenge_id": options.challenge_id.encode(),"credential":{"uv":false}})
                    .to_string()
            )
            .await
            .is_err()
    );
    assert!(
        service
            .authenticate(
                user,
                login,
                &json!({"challenge_id": options.challenge_id.encode(),"credential":{"uv":true}})
                    .to_string()
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn new_options_keep_each_login_challenge_independent() {
    let user = UserOid::generate();
    let login = identity_domain::authentication::LoginOid::generate();
    let (service, assertion) = enrolled_passkey(user).await;
    let old = service.begin_authentication(user, login).await.unwrap();
    let latest = service.begin_authentication(user, login).await.unwrap();
    service
        .authenticate(user, login, &assertion(&old))
        .await
        .unwrap();
    service
        .authenticate(user, login, &assertion(&latest))
        .await
        .unwrap();
}

fn registration_with_keys(count: usize) -> (PasskeyService, Arc<MemoryRepo>, UserOid) {
    let user = UserOid::generate();
    let repo = Arc::new(MemoryRepo::default());
    repo.keys.lock().unwrap().insert(
        user,
        (0..count)
            .map(|index| PasskeyRecord {
                summary: PasskeySummary {
                    oid: PasskeyOid::generate(),
                    credential_id: PasskeyCredentialId::new(format!("existing-{index}")).unwrap(),
                    name: PasskeyName::new(format!("Key {index}")).unwrap(),
                },
                key: OpaquePasskeyKey::new(b"{}".as_slice()),
            })
            .collect(),
    );
    (
        PasskeyService::new(repo.clone(), repo.clone(), Arc::new(FakeAuthenticator)),
        repo,
        user,
    )
}

#[tokio::test]
async fn passkey_registration_stops_at_five_before_creating_a_challenge() {
    let (service, repo, user) = registration_with_keys(MAX_PASSKEYS_PER_USER);
    let error = service
        .begin_registration(
            user,
            identity_domain::authentication::SessionOid::generate(),
            "owner",
            Vec::new(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.code(),
        auth::AuthErrorCode::PasskeyLimitReached.code()
    );
    assert!(repo.challenges.lock().unwrap().is_empty());
}

#[tokio::test]
async fn passkey_registration_allows_a_fifth_and_reopens_after_deletion() {
    let (service, repo, user) = registration_with_keys(MAX_PASSKEYS_PER_USER - 1);
    let session = identity_domain::authentication::SessionOid::generate();
    let options = service
        .begin_registration(user, session, "owner", Vec::new())
        .await
        .unwrap();
    service
        .finish_registration(
            user,
            session,
            options.challenge_id,
            "New key",
            WebAuthnClientResponse::new("{}"),
        )
        .await
        .unwrap();
    assert_eq!(
        repo.list_passkey_summaries(user).await.unwrap().len(),
        MAX_PASSKEYS_PER_USER
    );
    assert!(
        service
            .begin_registration(user, session, "owner", Vec::new())
            .await
            .is_err()
    );

    let key = repo
        .list_passkey_summaries(user)
        .await
        .unwrap()
        .into_iter()
        .find(|key| key.name.as_str() == "New key")
        .unwrap();
    assert!(service.delete(user, key.oid).await.unwrap());
    assert!(
        service
            .begin_registration(user, session, "owner", Vec::new())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn registration_binds_the_prepared_recovery_batch_to_its_one_time_ceremony() {
    let (service, repo, user) = registration_with_keys(0);
    let session = identity_domain::authentication::SessionOid::generate();
    let options = service
        .begin_registration(
            user,
            session,
            "owner",
            vec![crate::authentication::mfa::test_hasher::stored(
                "prepared-batch",
            )],
        )
        .await
        .unwrap();
    service
        .finish_registration(
            user,
            session,
            options.challenge_id,
            "Laptop",
            WebAuthnClientResponse::new("{}"),
        )
        .await
        .unwrap();
    assert!(
        repo.registration_recovery_codes.lock().unwrap()[0].is_same_stored_code(
            &crate::authentication::mfa::test_hasher::stored("prepared-batch")
        )
    );
    assert!(
        service
            .finish_registration(
                user,
                session,
                options.challenge_id,
                "Replay",
                WebAuthnClientResponse::new("{}"),
            )
            .await
            .is_err()
    );
    assert_eq!(repo.list_passkey_summaries(user).await.unwrap().len(), 1);
}
