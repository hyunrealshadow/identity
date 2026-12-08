use crate::openid_connect::tests::fixtures::{
    rbac::{TestManagementAuthorityRepository, TestRbacRepository},
    scope_catalog::TestScopeCatalog,
    sessions::own_sessions,
};
use base64::engine::general_purpose::STANDARD;
use identity_domain::key::{DataProtectionError, DataProtectionKeyRing};
use jiff::{SignedDuration, Timestamp};

use crate::{
    error::AppError,
    key::runtime::{RuntimeKeyRing, RuntimeKeyRingProvider},
    openid_connect::{
        authorize::tests::fixtures::repositories::{
            ClientAuthorizationState, mock_grant_artifact_repo_with_state,
            mock_user_consent_repo_with_state,
        },
        remote::test_remote_fetcher,
        tests::fixtures::mocks::{
            MockClientCredentialRepository, MockKeyRepository as MockallKeyRepository,
            MockUserRepository,
        },
    },
    setting::Setting,
};
use identity_domain::user::repository::UserRepositoryError;

use super::*;

pub(in crate::openid_connect) fn provider_service() -> Arc<OpenIdProviderService> {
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

struct TestCipher;

impl DataProtectionCipher for TestCipher {
    fn encrypt(
        &self,
        _key: &[u8; DATA_PROTECTION_KEY_SIZE],
        plaintext: &[u8],
        _aad: &[u8],
    ) -> Result<([u8; 24], Vec<u8>), DataProtectionError> {
        Ok(([0u8; 24], plaintext.to_vec()))
    }

    fn decrypt(
        &self,
        _key: &[u8; DATA_PROTECTION_KEY_SIZE],
        _nonce: &[u8; 24],
        ciphertext: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, DataProtectionError> {
        Ok(ciphertext.to_vec())
    }
}

pub(in crate::openid_connect) fn test_signing_algorithm_detector()
-> Arc<dyn SigningAlgorithmDetector> {
    Arc::new(TestSigningAlgorithmDetector)
}

pub(in crate::openid_connect) fn test_data_protector() -> Arc<dyn DataProtector> {
    let raw_key = STANDARD.encode([0x42u8; 32]);
    let provider = StaticRuntimeKeyRingProvider {
        value: Arc::new(RuntimeKeyRing::new(
            DataProtectionKeyRing::new(vec![KeyWithMaterial {
                descriptor: KeyDescriptor {
                    oid: KeyOid::generate(),
                    key_type: KeyType::Symmetric,
                    key_use: KeyUse::Encryption,
                    algorithms: vec![],
                    key_ids: vec![],
                    has_certificate: false,
                    rotated_from: None,
                    created_at: Timestamp::now(),
                    expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
                    rotated_at: None,
                    revoked_at: None,
                    updated_at: None,
                },
                data: KeyData::Symmetric(SymmetricKeyData {
                    key: raw_key,
                    algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
                }),
            }]),
            None,
        )),
    };
    Arc::new(DataProtectorImpl::new(
        Arc::new(provider),
        Arc::new(TestCipher),
    ))
}

struct StaticRuntimeKeyRingProvider {
    value: Arc<RuntimeKeyRing>,
}

#[async_trait::async_trait]
impl RuntimeKeyRingProvider for StaticRuntimeKeyRingProvider {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        Arc::clone(&self.value)
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        Ok(())
    }
}

struct TestSigningAlgorithmDetector;

impl SigningAlgorithmDetector for TestSigningAlgorithmDetector {
    fn detect(&self, key: &KeyWithMaterial) -> Vec<JwaSigningAlgorithm> {
        match key.data {
            KeyData::Asymmetric(_) => vec![JwaSigningAlgorithm::Rs256],
            KeyData::Symmetric(_) => vec![],
        }
    }
}

pub(in crate::openid_connect) fn build_test_service(
    client_repo: Arc<dyn ClientRepository>,
    credential_repo: Arc<dyn ClientCredentialRepository>,
    login_repo: Arc<dyn LoginRepository>,
) -> AuthorizeService {
    let state = Arc::new(ClientAuthorizationState::default());
    let grant_artifact_repo = Arc::new(mock_grant_artifact_repo_with_state(Arc::clone(&state)));
    let user_consent_repo = Arc::new(mock_user_consent_repo_with_state(state));
    AuthorizeService::new(AuthorizeServiceDependencies {
        scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
        session_repo: own_sessions(),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        client_repo,
        credential_repo,
        grant_artifact_repo,
        user_consent_repo,
        login_repo,
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    })
}

pub(in crate::openid_connect) fn stub_key_repo() -> MockallKeyRepository {
    let mut mock = MockallKeyRepository::new();
    mock.expect_find_by_oid().returning(|_| Ok(None));
    mock.expect_list_active_asymmetric()
        .returning(|| Ok(vec![]));
    mock.expect_list_decryptable_symmetric()
        .returning(|| Ok(vec![]));
    mock.expect_list_active_jwks().returning(|| Ok(vec![]));
    mock
}

pub(in crate::openid_connect) fn stub_user_repo() -> MockUserRepository {
    let mut mock = MockUserRepository::new();
    mock.expect_find_by_oid().returning(|_| Ok(None));
    mock.expect_find_by_identifier()
        .returning(|_| Err(UserRepositoryError::UserNotFound));
    mock
}

pub(in crate::openid_connect) fn empty_cred_repo() -> MockClientCredentialRepository {
    let mut mock = MockClientCredentialRepository::new();
    mock.expect_find_active_by_client_oid_and_type()
        .returning(|_, _| Ok(vec![]));
    mock
}
