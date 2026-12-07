use async_trait::async_trait;
use identity_application::authentication::passkey::{
    PasskeyChallengeOptions, PasskeyService, WebAuthnClientResponse,
};
use identity_domain::{
    authentication::{
        AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod, ChallengeOid,
        ChallengePayload, ChallengePurpose, ChallengeRepository, ChallengeRepositoryError,
        DeliveryChallengeAdmission, DeliveryChallengeContext, DeliveryChallengeRequest,
        DeliveryChallengeStatus, EmailVerification, EmailVerificationAdmission,
        EmailVerificationOutcome, EmailVerificationRequest, InvitationAcceptance, LoginOid,
        NewAccount, RegistrationOutcome, SessionOid,
    },
    user::{
        CredentialData, CredentialType, OtpCredentialData, PasskeyOid, PasskeyRecord,
        PasskeySummary, Password, RecoveryCodeCredentialData, User, UserCredential,
        UserCredentialOid, UserInvitationStatus, UserOid,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    },
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

type Challenge = (ChallengeContext, ChallengePayload, Timestamp);
#[derive(Default)]
struct MemoryRepo {
    keys: Mutex<HashMap<UserOid, Vec<PasskeyRecord>>>,
    challenges: Mutex<HashMap<ChallengeOid, Challenge>>,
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
        _enrolling_login: Option<LoginOid>,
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
        _recovery_codes: Vec<RecoveryCodeCredentialData>,
        _enrolling_login: Option<LoginOid>,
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
        keys.entry(user).or_default().push(record);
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
        unreachable!()
    }

    async fn pending_email_verification(
        &self,
        _user_oid: UserOid,
        _now: Timestamp,
    ) -> Result<Option<EmailVerification>, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn cancel_email_verification(
        &self,
        _user_oid: UserOid,
    ) -> Result<bool, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn confirm_email_verification(
        &self,
        _token_digest: &str,
        _now: Timestamp,
    ) -> Result<EmailVerificationOutcome, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn find_invitation_for_user(
        &self,
        _user_oid: UserOid,
    ) -> Result<Option<UserInvitationStatus>, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn find_invitation_by_token(
        &self,
        _token_digest: &str,
        _now: Timestamp,
    ) -> Result<Option<User>, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn accept_invitation(
        &self,
        _token_digest: &str,
        _password: &Password,
        _now: Timestamp,
    ) -> Result<InvitationAcceptance, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn registration_email_exists(
        &self,
        _email_normalized: &str,
    ) -> Result<bool, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn latest_registration(
        &self,
        _login_oid: LoginOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        unreachable!()
    }

    async fn complete_registration(
        &self,
        _account: NewAccount,
    ) -> Result<RegistrationOutcome, ChallengeRepositoryError> {
        unreachable!()
    }
}

use super::WebAuthnAuthenticator;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_application::setting::{AppSettings, Setting};
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, PointConversionForm},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
};
use sha2::{Digest, Sha256};
// A software ES256 authenticator produces genuine attestation and assertion bytes.
// Production verification always runs through webauthn-rs, including origin and UV.
pub(crate) struct Authenticator {
    key: PKey<Private>,
    id: Vec<u8>,
}
impl Authenticator {
    pub(crate) fn new() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        Self {
            key: PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap(),
            id: Uuid::new_v4().as_bytes().to_vec(),
        }
    }
    fn client_data(options: &PasskeyChallengeOptions, kind: &str, origin: &str) -> Vec<u8> {
        let public_key: Value = serde_json::from_str(options.public_key.as_str()).unwrap();
        serde_json::to_vec(&json!({"type": kind, "challenge": public_key["challenge"], "origin": origin, "crossOrigin": false})).unwrap()
    }
    fn authenticator_data(&self, flags: u8, counter: u32) -> Vec<u8> {
        let mut bytes = Sha256::digest(b"login.example.com").to_vec();
        bytes.push(flags);
        bytes.extend(counter.to_be_bytes());
        bytes
    }
    pub(crate) fn registration(&self, options: &PasskeyChallengeOptions) -> WebAuthnClientResponse {
        let ec = self.key.ec_key().unwrap();
        let point = ec
            .public_key()
            .to_bytes(
                ec.group(),
                PointConversionForm::UNCOMPRESSED,
                &mut BigNumContext::new().unwrap(),
            )
            .unwrap();
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cbor_bytes(&mut cose, &point[1..33]);
        cose.push(0x22);
        cbor_bytes(&mut cose, &point[33..65]);
        let mut auth = self.authenticator_data(0x45, 0);
        auth.extend([0; 16]);
        auth.extend((self.id.len() as u16).to_be_bytes());
        auth.extend(&self.id);
        auth.extend(cose);
        let mut attestation = vec![
            0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67,
        ];
        attestation.extend(b"attStmt");
        attestation.push(0xa0);
        attestation.push(0x68);
        attestation.extend(b"authData");
        cbor_bytes(&mut attestation, &auth);
        let json = json!({"id": URL_SAFE_NO_PAD.encode(&self.id), "rawId": URL_SAFE_NO_PAD.encode(&self.id), "type": "public-key", "clientExtensionResults": {}, "response": {"clientDataJSON": URL_SAFE_NO_PAD.encode(Self::client_data(options, "webauthn.create", "https://login.example.com")), "attestationObject": URL_SAFE_NO_PAD.encode(attestation), "transports": ["internal"]}});
        WebAuthnClientResponse::new(json.to_string())
    }
    pub(crate) fn assertion(
        &self,
        options: &PasskeyChallengeOptions,
        origin: &str,
        uv: bool,
        counter: u32,
    ) -> String {
        let client = Self::client_data(options, "webauthn.get", origin);
        let auth = self.authenticator_data(if uv { 0x05 } else { 0x01 }, counter);
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(&auth).unwrap();
        signer.update(&Sha256::digest(&client)).unwrap();
        let signature = signer.sign_to_vec().unwrap();
        json!({"challenge_id": options.challenge_id.encode(), "credential": {"id": URL_SAFE_NO_PAD.encode(&self.id), "rawId": URL_SAFE_NO_PAD.encode(&self.id), "type": "public-key", "clientExtensionResults": {}, "response": {"clientDataJSON": URL_SAFE_NO_PAD.encode(client), "authenticatorData": URL_SAFE_NO_PAD.encode(auth), "signature": URL_SAFE_NO_PAD.encode(signature), "userHandle": null}}}).to_string()
    }
}
fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    if bytes.len() < 24 {
        out.push(0x40 | bytes.len() as u8);
    } else if bytes.len() <= 255 {
        out.extend([0x58, bytes.len() as u8]);
    } else {
        out.push(0x59);
        out.extend((bytes.len() as u16).to_be_bytes());
    }
    out.extend(bytes);
}

fn fixture() -> (
    PasskeyService,
    Arc<MemoryRepo>,
    UserOid,
    SessionOid,
    Authenticator,
) {
    let repo = Arc::new(MemoryRepo::default());
    let settings = Setting::fixed(AppSettings {
        login_domain: Some("https://login.example.com".to_owned()),
        ..AppSettings::default()
    });
    (
        PasskeyService::new(
            repo.clone(),
            repo.clone(),
            Arc::new(WebAuthnAuthenticator::new(settings)),
        ),
        repo,
        UserOid::generate(),
        SessionOid::generate(),
        Authenticator::new(),
    )
}

#[tokio::test]
async fn concurrent_ceremonies_cannot_accept_a_stale_counter_snapshot() {
    let (service, _, user, session, authenticator) = fixture();
    let registration = service
        .begin_registration(user, session, "person@example.com", Vec::new())
        .await
        .unwrap();
    service
        .finish_registration(
            user,
            session,
            registration.challenge_id,
            "Laptop",
            authenticator.registration(&registration),
        )
        .await
        .unwrap();
    let first_login = LoginOid::generate();
    let second_login = LoginOid::generate();
    let first = service
        .begin_authentication(user, first_login)
        .await
        .unwrap();
    let second = service
        .begin_authentication(user, second_login)
        .await
        .unwrap();
    service
        .authenticate(
            user,
            first_login,
            &authenticator.assertion(&first, "https://login.example.com", true, 2),
        )
        .await
        .unwrap();
    assert!(
        service
            .authenticate(
                user,
                second_login,
                &authenticator.assertion(&second, "https://login.example.com", true, 1)
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn passkeys_without_signature_counters_can_authenticate_repeatedly() {
    let (service, _, user, session, authenticator) = fixture();
    let registration = service
        .begin_registration(user, session, "person@example.com", Vec::new())
        .await
        .unwrap();
    service
        .finish_registration(
            user,
            session,
            registration.challenge_id,
            "Synced passkey",
            authenticator.registration(&registration),
        )
        .await
        .unwrap();
    let login = LoginOid::generate();
    for _ in 0..2 {
        let options = service.begin_authentication(user, login).await.unwrap();
        service
            .authenticate(
                user,
                login,
                &authenticator.assertion(&options, "https://login.example.com", true, 0),
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn registration_and_signed_login_are_bound_and_single_use() {
    let (service, _, user, session, authenticator) = fixture();
    let registration = service
        .begin_registration(user, session, "person@example.com", Vec::new())
        .await
        .unwrap();
    let credential = authenticator.registration(&registration);
    assert!(
        service
            .finish_registration(
                user,
                SessionOid::generate(),
                registration.challenge_id,
                "Laptop",
                credential.clone()
            )
            .await
            .is_err()
    );
    service
        .finish_registration(
            user,
            session,
            registration.challenge_id,
            "Laptop",
            credential.clone(),
        )
        .await
        .unwrap();
    assert!(
        service
            .finish_registration(
                user,
                session,
                registration.challenge_id,
                "Laptop",
                credential
            )
            .await
            .is_err()
    );
    let login = LoginOid::generate();
    let options = service.begin_authentication(user, login).await.unwrap();
    let allow_credentials: Value = serde_json::from_str(options.public_key.as_str()).unwrap();
    assert_eq!(
        allow_credentials["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let assertion = authenticator.assertion(&options, "https://login.example.com", true, 1);
    assert!(
        service
            .authenticate(UserOid::generate(), login, &assertion)
            .await
            .is_err()
    );
    assert!(
        service
            .authenticate(user, LoginOid::generate(), &assertion)
            .await
            .is_err()
    );
    service.authenticate(user, login, &assertion).await.unwrap();
    assert!(service.authenticate(user, login, &assertion).await.is_err());
    let stored = service.list(user).await.unwrap().pop().unwrap();
    assert!(
        !service
            .delete(UserOid::generate(), stored.oid)
            .await
            .unwrap()
    );
    assert_eq!(service.list(user).await.unwrap().len(), 1);
    let options = service.begin_authentication(user, login).await.unwrap();
    service.delete(user, stored.oid).await.unwrap();
    assert!(
        service
            .authenticate(
                user,
                login,
                &authenticator.assertion(&options, "https://login.example.com", true, 2)
            )
            .await
            .is_err()
    );
    assert!(service.begin_authentication(user, login).await.is_err());
}

#[tokio::test]
async fn rejects_origin_uv_signature_counter_and_expired_challenges() {
    let (service, repo, user, session, authenticator) = fixture();
    let options = service
        .begin_registration(user, session, "person@example.com", Vec::new())
        .await
        .unwrap();
    service
        .finish_registration(
            user,
            session,
            options.challenge_id,
            "Laptop",
            authenticator.registration(&options),
        )
        .await
        .unwrap();
    let login = LoginOid::generate();
    for (origin, uv) in [
        ("https://evil.example.com", true),
        ("https://login.example.com", false),
    ] {
        let options = service.begin_authentication(user, login).await.unwrap();
        assert!(
            service
                .authenticate(
                    user,
                    login,
                    &authenticator.assertion(&options, origin, uv, 1)
                )
                .await
                .is_err()
        );
    }
    let options = service.begin_authentication(user, login).await.unwrap();
    let mut assertion: Value = serde_json::from_str(&authenticator.assertion(
        &options,
        "https://login.example.com",
        true,
        1,
    ))
    .unwrap();
    assertion["credential"]["response"]["signature"] = json!(URL_SAFE_NO_PAD.encode([0_u8; 64]));
    assert!(
        service
            .authenticate(user, login, &assertion.to_string())
            .await
            .is_err()
    );
    let options = service.begin_authentication(user, login).await.unwrap();
    service
        .authenticate(
            user,
            login,
            &authenticator.assertion(&options, "https://login.example.com", true, 2),
        )
        .await
        .unwrap();
    let options = service.begin_authentication(user, login).await.unwrap();
    assert!(
        service
            .authenticate(
                user,
                login,
                &authenticator.assertion(&options, "https://login.example.com", true, 1)
            )
            .await
            .is_err()
    );
    let options = service.begin_authentication(user, login).await.unwrap();
    repo.challenges
        .lock()
        .unwrap()
        .get_mut(&ChallengeOid::from_uuid(options.challenge_id.as_uuid()))
        .unwrap()
        .2 = Timestamp::now() - SignedDuration::from_secs(1);
    assert!(
        service
            .authenticate(
                user,
                login,
                &authenticator.assertion(&options, "https://login.example.com", true, 3)
            )
            .await
            .is_err()
    );
}
