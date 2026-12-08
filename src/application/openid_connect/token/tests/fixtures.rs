use std::time::{Duration, SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use identity_domain::key::DataProtectionError;
use jiff::{SignedDuration, Timestamp};
use openssl::pkey::PKey;

use crate::{
    data_protection::DataProtector,
    openid_connect::tests::fixtures::mocks::{
        MockClientCredentialRepository, MockDeviceAuthorizationRepository, MockKeyRepository,
    },
    setting::Setting,
};
use identity_domain::user::repository::{UserIdentifierUpdate, UserProfilePatch};

use super::*;

pub(super) use crate::openid_connect::tests::fixtures::mocks::{
    MockClientAuthorizationRepository, mock_client_auth_repo,
};

mod clients;

pub(super) use crate::openid_connect::tests::fixtures::{
    rbac::{
        TestManagementAuthorityRepository, TestOAuthResources, TestRbacRepository,
        business_resource, delegated_user_state, oauth_resource,
    },
    sessions::{active_session, sessions_of, sessions_with},
};
pub(super) use clients::{
    AccessClaimsClientRepository, AssignedScopesClientRepository, AuthMethodClientRepository,
    IdTokenAlgorithmClientRepository, InMemoryClientRepository, MachineAlgorithmClientRepository,
    MachineClientRepository, MixedClientRepository, RegisteredPublicClientRepository,
    RestrictedGrantClientRepository, ScopedClaimsClientRepository,
};

pub(super) const CLIENT_SECRET_JWT_SECRET: &str =
    "client-secret-jwt-secret-64-bytes-minimum-for-hs384-and-hs512";

pub(super) struct InMemoryDataProtector;

impl InMemoryDataProtector {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

pub(super) fn signing_algorithm_detector() -> Arc<dyn SigningAlgorithmDetector> {
    Arc::new(InMemorySigningAlgorithmDetector)
}

struct InMemorySigningAlgorithmDetector;

impl SigningAlgorithmDetector for InMemorySigningAlgorithmDetector {
    fn detect(&self, key: &KeyWithMaterial) -> Vec<JwaSigningAlgorithm> {
        let KeyData::Asymmetric(data) = &key.data else {
            return vec![];
        };

        if let Some(algorithm) = data
            .certificate
            .as_deref()
            .and_then(|value| value.parse().ok())
        {
            return vec![algorithm];
        }

        let pem = data.private_key.as_bytes();
        [
            (
                JwaSigningAlgorithm::Ps256,
                PS256.signer_from_pem(pem).is_ok(),
            ),
            (
                preferred_rsa_algorithm(pem),
                RS256.signer_from_pem(pem).is_ok(),
            ),
            (
                JwaSigningAlgorithm::Es256,
                ES256.signer_from_pem(pem).is_ok(),
            ),
            (
                JwaSigningAlgorithm::Es384,
                ES384.signer_from_pem(pem).is_ok(),
            ),
            (
                JwaSigningAlgorithm::Es512,
                ES512.signer_from_pem(pem).is_ok(),
            ),
            (
                JwaSigningAlgorithm::Es256k,
                ES256K.signer_from_pem(pem).is_ok(),
            ),
            (
                JwaSigningAlgorithm::EdDsa,
                EdDSA.signer_from_pem(pem).is_ok(),
            ),
        ]
        .into_iter()
        .filter_map(|(algorithm, supported)| supported.then_some(algorithm))
        .collect()
    }
}

fn preferred_rsa_algorithm(pem: &[u8]) -> JwaSigningAlgorithm {
    let Ok(key) = PKey::private_key_from_pem(pem) else {
        return JwaSigningAlgorithm::Rs256;
    };
    let Ok(rsa) = key.rsa() else {
        return JwaSigningAlgorithm::Rs256;
    };
    let bits = rsa.size() * 8;
    if bits >= 4096 {
        JwaSigningAlgorithm::Rs512
    } else if bits >= 3072 {
        JwaSigningAlgorithm::Rs384
    } else {
        JwaSigningAlgorithm::Rs256
    }
}

/// A protector whose key material cannot be read.
pub(super) struct UnreadableKeyProtector;

#[async_trait::async_trait]
impl DataProtector for UnreadableKeyProtector {
    async fn protect(
        &self,
        _purpose: &str,
        _plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        Err(unreadable_key())
    }

    async fn unprotect(
        &self,
        _purpose: &str,
        _token: &str,
    ) -> Result<Vec<u8>, DataProtectionError> {
        Err(unreadable_key())
    }
}

fn unreadable_key() -> DataProtectionError {
    DataProtectionError::Internal(Box::new(std::io::Error::other("unreadable key")))
}

#[async_trait::async_trait]
impl DataProtector for InMemoryDataProtector {
    async fn protect(
        &self,
        _purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        Ok(STANDARD.encode(plaintext))
    }

    async fn unprotect(&self, _purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError> {
        STANDARD
            .decode(token)
            .map_err(|_| DataProtectionError::InvalidProtectedPayload)
    }
}

pub(super) fn provider_service() -> Arc<OpenIdProviderService> {
    Arc::new(
        crate::openid_connect::tests::fixtures::provider::test_provider(
            crate::openid_connect::provider::OpenIdProviderSettings {
                app: Setting::fixed(AppSettings {
                    console_domain: None,
                    domain: Some("https://identity.example.com".to_string()),
                    login_domain: None,
                    login_client_id: None,
                    console_client_id: None,
                }),
                installation: Setting::fixed(InstallationSettings {
                    initialized: true,
                    initialized_at: Some(Timestamp::now()),
                }),
                ..Default::default()
            },
        ),
    )
}

pub(super) fn key_repo_with_keys_and_bindings(
    keys: Vec<KeyWithMaterial>,
    bindings: Vec<KeyJwk>,
) -> MockKeyRepository {
    let mut mock = MockKeyRepository::new();
    let k = keys.clone();
    mock.expect_find_by_oid()
        .returning(move |oid| Ok(k.iter().find(|key| key.descriptor.oid == oid).cloned()));
    let k = keys.clone();
    mock.expect_list_active_asymmetric()
        .returning(move || Ok(k.clone()));
    let k = keys;
    mock.expect_list_decryptable_symmetric()
        .returning(move || Ok(k.clone()));
    let b = bindings.clone();
    mock.expect_list_active_jwks()
        .returning(move || Ok(b.clone()));
    let b = bindings;
    mock.expect_find_active_jwk_by_key_oid_and_algorithm()
        .returning(move |oid, alg| {
            Ok(b.iter()
                .find(|b| b.key_oid == oid && b.algorithm.as_str() == alg.as_str())
                .cloned())
        });
    mock
}

pub(super) struct InMemoryUserRepository {
    pub(super) user: User,
}

#[async_trait]
impl UserRepository for InMemoryUserRepository {
    async fn find_by_identifier(&self, _identifier: &str) -> Result<User, UserRepositoryError> {
        Ok(self.user.clone())
    }

    async fn find_by_oid(&self, oid: UserOid) -> Result<Option<User>, UserRepositoryError> {
        Ok((self.user.oid == oid).then_some(self.user.clone()))
    }

    async fn increment_failed_attempts(
        &self,
        _user_oid: UserOid,
        _lock_threshold: i32,
        _lock_until: Timestamp,
    ) -> Result<i32, UserRepositoryError> {
        Ok(self.user.failed_attempts + 1)
    }

    async fn reset_failed_attempts(&self, _user_oid: UserOid) -> Result<(), UserRepositoryError> {
        Ok(())
    }

    async fn update_identifier(
        &self,
        _oid: UserOid,
        _update: UserIdentifierUpdate,
    ) -> Result<Option<User>, UserRepositoryError> {
        Ok(None)
    }

    async fn update_profile(
        &self,
        _oid: UserOid,
        _patch: UserProfilePatch,
    ) -> Result<Option<User>, UserRepositoryError> {
        Ok(None)
    }
}

pub(super) fn cred_repo_with(
    credentials: Vec<ClientCredentialRecord>,
) -> MockClientCredentialRepository {
    let mut mock = MockClientCredentialRepository::new();
    mock.expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(credentials.clone()));
    mock.expect_record_authentication_failure()
        .returning(|_| Ok(()));
    mock
}

pub(super) fn build_token_service(
    repo: Arc<MockClientAuthorizationRepository>,
    user_oid: Uuid,
) -> TokenService {
    build_token_service_with_user(repo, locked_test_user(user_oid, false, None))
}

pub(super) fn locked_test_user(
    user_oid: Uuid,
    locked: bool,
    locked_until: Option<Timestamp>,
) -> User {
    User {
        oid: UserOid::from_uuid(user_oid),
        version: Uuid::new_v4(),
        email: "a@example.com".to_string(),
        email_normalized: "a@example.com".to_string(),
        name: "A".to_string(),
        name_normalized: "a".to_string(),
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
        locked,
        locked_until,
        required_actions: Default::default(),
        created_at: Timestamp::now(),
        updated_at: None,
    }
}

pub(super) fn build_token_service_with_user(
    repo: Arc<MockClientAuthorizationRepository>,
    user: User,
) -> TokenService {
    let user_oid = user.oid.as_uuid();
    let mut service =
        build_token_service_with_client_repo(repo, user_oid, Arc::new(InMemoryClientRepository));
    service.user_repo = Arc::new(InMemoryUserRepository { user });
    service
}

pub(super) fn build_token_service_with_client_repo(
    repo: Arc<MockClientAuthorizationRepository>,
    user_oid: Uuid,
    client_repo: Arc<dyn ClientRepository>,
) -> TokenService {
    build_token_service_with_device_repo(
        repo.clone(),
        user_oid,
        client_repo,
        Arc::new(MockDeviceAuthorizationRepository::new()),
    )
}

pub(super) fn build_token_service_with_device_repo(
    repo: Arc<MockClientAuthorizationRepository>,
    user_oid: Uuid,
    client_repo: Arc<dyn ClientRepository>,
    device_repo: Arc<MockDeviceAuthorizationRepository>,
) -> TokenService {
    let rsa = Rsa::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
    let public_key = String::from_utf8(rsa.public_key_to_pem().unwrap()).unwrap();
    let key = KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::generate(),
            key_type: KeyType::Asymmetric,
            key_use: KeyUse::Signing,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: false,
            rotated_from: None,
            created_at: Timestamp::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            updated_at: None,
        },
        data: KeyData::Asymmetric(AsymmetricKeyData {
            public_key: public_key.clone(),
            private_key,
            certificate: None,
        }),
    };
    let binding = key_jwk_binding(&key, &key_data_algorithm(&key), Uuid::new_v4());

    TokenService::new(TokenServiceDependencies {
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        device_repo,
        client_authorization_repo: repo,
        key_repo: Arc::new(key_repo_with_keys_and_bindings(
            vec![key.clone()],
            vec![binding],
        )),
        user_repo: Arc::new(InMemoryUserRepository {
            user: User {
                oid: UserOid::from_uuid(user_oid),
                version: Uuid::new_v4(),
                email: "a@example.com".to_string(),
                email_normalized: "a@example.com".to_string(),
                name: "A".to_string(),
                name_normalized: "a".to_string(),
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
            },
        }),
        client_repo,
        credential_repo: Arc::new(cred_repo_with(vec![
            ClientCredentialRecord {
                summary: ClientCredentialSummary {
                    oid: ClientCredentialOid::generate(),
                    client_oid: ClientOid::from_uuid(Uuid::nil()),
                    kind: ClientCredentialType::ClientSecret,
                    hint: "token".to_string(),
                    expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
                    revoked_at: None,
                    created_at: Timestamp::now(),
                    updated_at: None,
                },
                data: ClientCredentialData::ClientSecret {
                    secret: "secret-123".to_string(),
                },
            },
            ClientCredentialRecord {
                summary: ClientCredentialSummary {
                    oid: ClientCredentialOid::generate(),
                    client_oid: ClientOid::from_uuid(Uuid::nil()),
                    kind: ClientCredentialType::ClientPublicKey,
                    hint: "private_key_jwt".to_string(),
                    expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
                    revoked_at: None,
                    created_at: Timestamp::now(),
                    updated_at: None,
                },
                data: ClientCredentialData::ClientPublicKey {
                    public_key,
                    jwk: None,
                },
            },
        ])),
        provider_service: provider_service(),
        signing_algorithm_detector: signing_algorithm_detector(),
        data_protector: InMemoryDataProtector::new(),
    })
}

pub(super) fn build_client_assertion_with_algorithm(
    private_key_pem: &str,
    alg: &str,
    client_id: &str,
    audience: &str,
) -> String {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");

    let mut payload = JwtPayload::new();
    let now = SystemTime::now();
    payload.set_issuer(client_id);
    payload.set_subject(client_id);
    payload.set_audience(vec![audience]);
    payload.set_issued_at(&now);
    payload.set_expires_at(&(now + Duration::from_secs(300)));
    payload.set_jwt_id(Uuid::new_v4().to_string());

    match alg {
        "RS256" => jwt::encode_with_signer(
            &payload,
            &header,
            &*RS256.signer_from_pem(private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap(),
        "ES256" => jwt::encode_with_signer(
            &payload,
            &header,
            &*ES256.signer_from_pem(private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap(),
        "EdDSA" => jwt::encode_with_signer(
            &payload,
            &header,
            &*EdDSA.signer_from_pem(private_key_pem.as_bytes()).unwrap(),
        )
        .unwrap(),
        other => panic!("unsupported test alg: {other}"),
    }
}

pub(super) fn build_client_secret_assertion(
    secret: &str,
    client_id: &str,
    audience: &str,
) -> String {
    build_client_secret_assertion_with_algorithm(secret, "HS256", client_id, audience)
}

pub(super) fn build_client_secret_assertion_with_algorithm(
    secret: &str,
    alg: &str,
    client_id: &str,
    audience: &str,
) -> String {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");

    let mut payload = JwtPayload::new();
    let now = SystemTime::now();
    payload.set_issuer(client_id);
    payload.set_subject(client_id);
    payload.set_audience(vec![audience]);
    payload.set_issued_at(&now);
    payload.set_expires_at(&(now + Duration::from_secs(300)));
    payload.set_jwt_id(Uuid::new_v4().to_string());

    match alg {
        "HS256" => jwt::encode_with_signer(
            &payload,
            &header,
            &*HS256.signer_from_bytes(secret.as_bytes()).unwrap(),
        )
        .unwrap(),
        "HS384" => jwt::encode_with_signer(
            &payload,
            &header,
            &*HS384.signer_from_bytes(secret.as_bytes()).unwrap(),
        )
        .unwrap(),
        "HS512" => jwt::encode_with_signer(
            &payload,
            &header,
            &*HS512.signer_from_bytes(secret.as_bytes()).unwrap(),
        )
        .unwrap(),
        other => panic!("unsupported test alg: {other}"),
    }
}
