use crate::secret::testing::stored_without_secret;
use std::{io::Error as IoError, sync::Arc};

use jiff::Timestamp;
use uuid::Uuid;

use super::{OpenIdProviderService, OpenIdProviderSettings, SigningAlgorithmDetector};
use crate::{
    authentication::settings::SessionSettings,
    domain::key::{
        JwaSigningAlgorithm, JwkAlgorithm, KeyData, KeyDescriptor, KeyJwk, KeyJwkOid, KeyOid,
        KeyType, KeyUse, KeyWithMaterial, PublicJwk, material::AsymmetricKeyData,
        repository::KeyRepositoryError,
    },
    install::settings::InstallationSettings,
    openid_connect::{
        settings::{DynamicRegistrationSettings, OpenIdConnectSettings},
        tests::fixtures::mocks::MockKeyRepository,
    },
    setting::{AppSettings, Setting, SettingsSnapshot},
};

#[cfg(feature = "allow-none-alg")]
use std::iter;

fn static_settings(
    settings: SettingsSnapshot,
    dynamic_client_registration: bool,
) -> OpenIdProviderSettings {
    OpenIdProviderSettings {
        app: Setting::fixed(settings.section::<AppSettings>()),
        installation: Setting::fixed(settings.section::<InstallationSettings>()),
        oidc: Setting::fixed(OpenIdConnectSettings {
            dynamic_registration: DynamicRegistrationSettings {
                enabled: dynamic_client_registration,
            },
            ..settings.section::<OpenIdConnectSettings>()
        }),
        session: Setting::fixed(settings.section::<SessionSettings>()),
    }
}

#[cfg(feature = "allow-none-alg")]
fn expected_id_token_algorithms(values: &[&str]) -> Vec<String> {
    values
        .iter()
        .copied()
        .chain(iter::once("none"))
        .map(str::to_owned)
        .collect()
}

#[cfg(not(feature = "allow-none-alg"))]
fn expected_id_token_algorithms(values: &[&str]) -> Vec<String> {
    values.iter().copied().map(str::to_owned).collect()
}

fn key_repo_with_keys(keys: Vec<KeyWithMaterial>) -> MockKeyRepository {
    key_repo_with_keys_and_bindings(keys, Vec::new())
}

fn key_repo_with_keys_and_bindings(
    keys: Vec<KeyWithMaterial>,
    bindings: Vec<KeyJwk>,
) -> MockKeyRepository {
    let mut mock = MockKeyRepository::new();
    let k = keys.clone();
    mock.expect_find_by_oid().returning(move |oid| {
        Ok(k.iter()
            .find(|key| key.descriptor.oid == oid)
            .cloned()
            .map(stored_without_secret))
    });
    let k = keys;
    mock.expect_list_active_asymmetric()
        .returning(move || Ok(k.iter().cloned().map(stored_without_secret).collect()));
    mock.expect_list_unrevoked_symmetric()
        .returning(|| Ok(vec![]));
    mock.expect_list_active_jwks()
        .returning(move || Ok(bindings.clone()));
    mock
}

fn key_repo_failing() -> MockKeyRepository {
    let mut mock = MockKeyRepository::new();
    mock.expect_find_by_oid().returning(|_| Ok(None));
    mock.expect_list_active_asymmetric().returning(|| {
        Err(KeyRepositoryError::Storage(Box::new(IoError::other(
            "boom",
        ))))
    });
    mock.expect_list_unrevoked_symmetric()
        .returning(|| Ok(vec![]));
    mock.expect_list_active_jwks().returning(|| Ok(vec![]));
    mock
}

struct TestSigningAlgorithmDetector;

impl SigningAlgorithmDetector for TestSigningAlgorithmDetector {
    fn detect(&self, public_key_pem: &str) -> Vec<JwaSigningAlgorithm> {
        match public_key_pem {
            "rsa" => vec![
                JwaSigningAlgorithm::Rs256,
                JwaSigningAlgorithm::Rs384,
                JwaSigningAlgorithm::Rs512,
            ],
            "ps256" => vec![JwaSigningAlgorithm::Ps256],
            "ps384" => vec![JwaSigningAlgorithm::Ps384],
            "ps512" => vec![JwaSigningAlgorithm::Ps512],
            "ec-p256" => vec![JwaSigningAlgorithm::Es256],
            "ec-p384" => vec![JwaSigningAlgorithm::Es384],
            "ec-p521" => vec![JwaSigningAlgorithm::Es512],
            "ec-secp256k1" => vec![JwaSigningAlgorithm::Es256k],
            "ed25519" => vec![JwaSigningAlgorithm::EdDsa],
            _ => vec![],
        }
    }
}

fn test_signing_algorithm_detector() -> Arc<dyn SigningAlgorithmDetector> {
    Arc::new(TestSigningAlgorithmDetector)
}

fn make_asymmetric_key(private_key_pem: String) -> KeyWithMaterial {
    KeyWithMaterial {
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
            public_key: private_key_pem.clone(),
            private_key: private_key_pem,
            certificate: None,
        }),
    }
}

fn generate_rsa_pem() -> String {
    "rsa".to_owned()
}

fn generate_rsa_pss_pem(alg: &str) -> String {
    match alg {
        "PS256" => "ps256".to_owned(),
        "PS384" => "ps384".to_owned(),
        "PS512" => "ps512".to_owned(),
        other => panic!("unsupported RSA-PSS test alg: {other}"),
    }
}

fn generate_ec_p256_pem() -> String {
    "ec-p256".to_owned()
}

fn generate_ec_p384_pem() -> String {
    "ec-p384".to_owned()
}

fn generate_ec_p521_pem() -> String {
    "ec-p521".to_owned()
}

fn generate_ec_secp256k1_pem() -> String {
    "ec-secp256k1".to_owned()
}

fn generate_ed25519_pem() -> String {
    "ed25519".to_owned()
}

impl OpenIdProviderService {
    pub(super) async fn for_test(state: SettingsSnapshot) -> Self {
        crate::openid_connect::tests::fixtures::provider::test_provider(static_settings(
            state, false,
        ))
    }

    pub(super) async fn for_test_with_registration(state: SettingsSnapshot) -> Self {
        crate::openid_connect::tests::fixtures::provider::test_provider(static_settings(
            state, true,
        ))
    }
}

mod algorithms;
mod discovery;
mod scope_catalog;
mod signing;
