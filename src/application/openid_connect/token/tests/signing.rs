use serde_json::{Value, from_value, json, to_value};

use super::*;
use crate::error::code::AppErrorCode;
use crate::key::jwk_wire::PublicJwkWire;
use crate::openid_connect::UserInfoClaims;
use crate::openid_connect::token::tests::fixtures::{
    AssignedScopesClientRepository, TestAuthorityQueryRepository,
    TestManagementAuthorityRepository, UserInfoAlgorithmClientRepository,
    key_repo_with_keys_and_bindings, mock_grant_artifact_repo, sessions_of, sessions_with,
    use_keys,
};

pub(super) fn expected_at_hash(access_token: &str) -> String {
    expected_at_hash_for_alg(access_token, "RS256")
}

pub(super) fn expected_at_hash_for_alg(access_token: &str, alg: &str) -> String {
    match alg {
        "RS384" | "PS384" | "ES384" => {
            let digest = Sha384::digest(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..24])
        }
        "RS512" | "PS512" | "ES512" | "EdDSA" => {
            let digest = Sha512::digest(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..32])
        }
        _ => {
            let digest = Sha256::digest(access_token.as_bytes());
            URL_SAFE_NO_PAD.encode(&digest[..16])
        }
    }
}

pub(super) fn key_jwk_binding(key: &KeyWithMaterial, alg: &str, binding_oid: Uuid) -> KeyJwk {
    let private_key = match &key.data {
        KeyData::Asymmetric(data) => data.private_key.as_str(),
        KeyData::Symmetric(_) => panic!("signing key bindings require asymmetric keys"),
    };

    let mut jwk = if let Ok(key_pair) = RsaPssKeyPair::from_pem(private_key, None, None, None) {
        key_pair.to_jwk_public_key()
    } else if let Ok(key_pair) = RsaKeyPair::from_pem(private_key) {
        key_pair.to_jwk_public_key()
    } else if let Ok(key_pair) = EcKeyPair::from_pem(private_key, None) {
        key_pair.to_jwk_public_key()
    } else if let Ok(key_pair) = EdKeyPair::from_pem(private_key) {
        key_pair.to_jwk_public_key()
    } else {
        panic!("unsupported test key format");
    };

    jwk.set_key_use("sig");
    jwk.set_algorithm(alg);
    jwk.set_key_id(binding_oid.to_string());

    KeyJwk {
        oid: KeyJwkOid::from_uuid(binding_oid),
        key_oid: key.descriptor.oid,
        algorithm: alg.parse().unwrap(),
        jwk: from_value::<PublicJwkWire>(to_value(jwk).unwrap())
            .unwrap()
            .into(),
        created_at: Timestamp::now(),
    }
}

pub(super) fn key_for_algorithm(alg: &str) -> KeyWithMaterial {
    let data = rsa_pss_key_for_algorithm(alg).unwrap_or_else(|| key_data_for_algorithm(alg));
    KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::generate(),
            key_type: KeyType::Asymmetric,
            key_use: KeyUse::Signing,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: true,
            rotated_from: None,
            created_at: Timestamp::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            updated_at: None,
        },
        data: KeyData::Asymmetric(AsymmetricKeyData {
            certificate: Some(alg.to_owned()),
            ..data
        }),
    }
}

pub(super) fn key_data_for_algorithm(alg: &str) -> AsymmetricKeyData {
    match alg {
        "RS256" => rsa_key_data(2048),
        "RS384" => rsa_key_data(3072),
        "RS512" => rsa_key_data(4096),
        "ES256" => ec_key_data(EcCurve::P256),
        "ES384" => ec_key_data(EcCurve::P384),
        "ES512" => ec_key_data(EcCurve::P521),
        "ES256K" => ec_key_data(EcCurve::Secp256k1),
        "EdDSA" => ed_key_data(EdCurve::Ed25519),
        other => panic!("unsupported test alg: {other}"),
    }
}

pub(super) fn rsa_key_data(bits: u32) -> AsymmetricKeyData {
    let jwk = Jwk::generate_rsa_key(bits).unwrap();
    let key_pair = RsaKeyPair::from_jwk(&jwk).unwrap();
    AsymmetricKeyData {
        private_key: String::from_utf8(key_pair.to_pem_private_key()).unwrap(),
        public_key: String::from_utf8(key_pair.to_pem_public_key()).unwrap(),
        certificate: None,
    }
}

pub(super) fn ec_key_data(curve: EcCurve) -> AsymmetricKeyData {
    let jwk = Jwk::generate_ec_key(curve).unwrap();
    let key_pair = EcKeyPair::from_jwk(&jwk).unwrap();
    AsymmetricKeyData {
        private_key: String::from_utf8(key_pair.to_pem_private_key()).unwrap(),
        public_key: String::from_utf8(key_pair.to_pem_public_key()).unwrap(),
        certificate: None,
    }
}

pub(super) fn ed_key_data(curve: EdCurve) -> AsymmetricKeyData {
    let jwk = Jwk::generate_ed_key(curve).unwrap();
    let key_pair = EdKeyPair::from_jwk(&jwk).unwrap();
    AsymmetricKeyData {
        private_key: String::from_utf8(key_pair.to_pem_private_key()).unwrap(),
        public_key: String::from_utf8(key_pair.to_pem_public_key()).unwrap(),
        certificate: None,
    }
}

pub(super) struct TestKeyJwkGenerator;

pub(super) struct TestAsymmetricKeyGenerator;

impl AsymmetricKeyGenerator for TestAsymmetricKeyGenerator {
    fn generate(&self, _spec: &AsymmetricKeySpec) -> Result<AsymmetricKeyData, KeyMaterialError> {
        Ok(key_data_for_algorithm("RS256"))
    }
}

impl KeyJwkGenerator for TestKeyJwkGenerator {
    fn generate(
        &self,
        _private_key_pem: &str,
        _certificate_pem: Option<&str>,
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        Ok(vec![])
    }

    fn generate_for(
        &self,
        _private_key_pem: &str,
        _certificate_pem: Option<&str>,
        _signing: &[identity_domain::key::JwaSigningAlgorithm],
    ) -> Result<Vec<GeneratedKeyJwk>, AppError> {
        Ok(vec![])
    }

    fn generate_for_encryption(
        &self,
        _private_key_pem: &str,
        _encryption: identity_domain::key::JwaEncryptionAlgorithm,
    ) -> Result<GeneratedKeyJwk, AppError> {
        Err(crate::error::codes::common::error::InternalError.into_error())
    }
}

pub(super) fn test_key_jwk_generator() -> Arc<dyn KeyJwkGenerator> {
    Arc::new(TestKeyJwkGenerator)
}

pub(super) fn rsa_pss_key_for_algorithm(alg: &str) -> Option<AsymmetricKeyData> {
    let (hash, salt_len) = match alg {
        "PS256" => (SHA_256, 32),
        "PS384" => (SHA_384, 48),
        "PS512" => (SHA_512, 64),
        _ => return None,
    };
    let key_pair = RsaPssKeyPair::generate(2048, hash, hash, salt_len).unwrap();

    Some(AsymmetricKeyData {
        private_key: String::from_utf8(key_pair.to_pem_private_key()).unwrap(),
        public_key: String::from_utf8(key_pair.to_pem_public_key()).unwrap(),
        certificate: None,
    })
}

pub(super) fn decode_jwt_with_alg(token: &str, public_key_pem: &str, alg: &str) -> JwtPayload {
    let public_key = public_key_pem.as_bytes();
    match alg {
        "RS256" => jwt::decode_with_verifier(token, &*RS256.verifier_from_pem(public_key).unwrap()),
        "RS384" => jwt::decode_with_verifier(token, &*RS384.verifier_from_pem(public_key).unwrap()),
        "RS512" => jwt::decode_with_verifier(token, &*RS512.verifier_from_pem(public_key).unwrap()),
        "PS256" => jwt::decode_with_verifier(token, &*PS256.verifier_from_pem(public_key).unwrap()),
        "PS384" => jwt::decode_with_verifier(token, &*PS384.verifier_from_pem(public_key).unwrap()),
        "PS512" => jwt::decode_with_verifier(token, &*PS512.verifier_from_pem(public_key).unwrap()),
        "ES256" => jwt::decode_with_verifier(token, &*ES256.verifier_from_pem(public_key).unwrap()),
        "ES384" => jwt::decode_with_verifier(token, &*ES384.verifier_from_pem(public_key).unwrap()),
        "ES512" => jwt::decode_with_verifier(token, &*ES512.verifier_from_pem(public_key).unwrap()),
        "ES256K" => {
            jwt::decode_with_verifier(token, &*ES256K.verifier_from_pem(public_key).unwrap())
        }
        "EdDSA" => jwt::decode_with_verifier(token, &*EdDSA.verifier_from_pem(public_key).unwrap()),
        other => panic!("unsupported test alg: {other}"),
    }
    .unwrap()
    .0
}

pub(super) fn build_token_service_with_key(
    repo: Arc<MockGrantArtifactRepository>,
    key: KeyWithMaterial,
    user_oid: Uuid,
) -> TokenService {
    let binding = key_jwk_binding(
        &key,
        &key_data_algorithm(&key),
        key.descriptor.oid.as_uuid(),
    );
    let (stored_keys, stored_bindings) = (vec![key.clone()], vec![binding]);
    TokenService::new(TokenServiceDependencies {
        sealer: crate::secret::testing::test_sealer(),
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        grant_artifact_repo: repo,
        key_repo: Arc::new(key_repo_with_keys_and_bindings(
            stored_keys.clone(),
            stored_bindings.clone(),
        )),
        user_repo: Arc::new(InMemoryUserRepository {
            user: test_user(user_oid),
        }),
        client_repo: Arc::new(InMemoryClientRepository),
        credential_repo: Arc::new(cred_repo_with(vec![
            crate::client::credential::sealed_secret_record(
                ClientCredentialSummary {
                    oid: ClientCredentialOid::generate(),
                    client_oid: ClientOid::from_uuid(Uuid::nil()),
                    kind: ClientCredentialType::ClientSecret,
                    hint: "token".to_string(),
                    expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
                    revoked_at: None,
                    created_at: Timestamp::now(),
                    updated_at: None,
                },
                "secret-123".to_string(),
            ),
        ])),
        provider_service: provider_service(),
        data_protector: InMemoryDataProtector::new(),
    })
    .with_runtime_key_ring(opened_key_ring(&stored_keys, &stored_bindings))
}

pub(super) fn build_token_service_with_scoped_claims(
    repo: Arc<MockGrantArtifactRepository>,
    user_oid: Uuid,
) -> (TokenService, Vec<u8>) {
    let key = key_for_algorithm("RS256");
    let public_key = match &key.data {
        KeyData::Asymmetric(data) => data.public_key.as_bytes().to_vec(),
        KeyData::Symmetric(_) => unreachable!("test signing key must be asymmetric"),
    };
    let binding = key_jwk_binding(
        &key,
        &key_data_algorithm(&key),
        key.descriptor.oid.as_uuid(),
    );
    let user = test_user(user_oid);
    let (stored_keys, stored_bindings) = (vec![key.clone()], vec![binding]);
    (
        TokenService::new(TokenServiceDependencies {
            sealer: crate::secret::testing::test_sealer(),
            session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
            authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
            grant_artifact_repo: repo,
            key_repo: Arc::new(key_repo_with_keys_and_bindings(
                stored_keys.clone(),
                stored_bindings.clone(),
            )),
            user_repo: Arc::new(InMemoryUserRepository { user: user.clone() }),
            client_repo: Arc::new(ScopedClaimsClientRepository),
            credential_repo: Arc::new(cred_repo_with(vec![
                crate::client::credential::sealed_secret_record(
                    ClientCredentialSummary {
                        oid: ClientCredentialOid::generate(),
                        client_oid: ClientOid::from_uuid(Uuid::nil()),
                        kind: ClientCredentialType::ClientSecret,
                        hint: "token".to_string(),
                        expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
                        revoked_at: None,
                        created_at: Timestamp::now(),
                        updated_at: None,
                    },
                    "secret-123".to_string(),
                ),
            ])),
            provider_service: provider_service(),
            data_protector: InMemoryDataProtector::new(),
        })
        .with_runtime_key_ring(opened_key_ring(&stored_keys, &stored_bindings)),
        public_key,
    )
}

pub(super) struct StaticRuntimeKeyRingProvider {
    value: Arc<RuntimeKeyRing>,
}

#[async_trait]
impl RuntimeKeyRingProvider for StaticRuntimeKeyRingProvider {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        Arc::clone(&self.value)
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        Ok(())
    }
}

#[tokio::test]
pub(super) async fn signing_key_provider_avoids_hot_path_repository_queries() {
    let key = key_for_algorithm("RS256");
    let private_key_pem = match &key.data {
        KeyData::Asymmetric(data) => data.private_key.clone(),
        KeyData::Symmetric(_) => unreachable!(),
    };
    let provider = Arc::new(StaticRuntimeKeyRingProvider {
        value: Arc::new(RuntimeKeyRing::new(
            DataProtectionKeyRing::new(vec![]),
            Some(RuntimeSigningKey {
                key_id: Uuid::new_v4().to_string(),
                private_key_pem,
                algorithm: "RS256".parse().unwrap(),
            }),
        )),
    });

    let service = TokenService::new(TokenServiceDependencies {
        sealer: crate::secret::testing::test_sealer(),
        session_repo: sessions_of(identity_domain::user::UserOid::generate()),
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        grant_artifact_repo: Arc::new(MockGrantArtifactRepository::new()),
        key_repo: Arc::new(MockKeyRepository::new()),
        user_repo: Arc::new(InMemoryUserRepository {
            user: test_user(Uuid::new_v4()),
        }),
        client_repo: Arc::new(InMemoryClientRepository),
        credential_repo: Arc::new(cred_repo_with(vec![])),
        provider_service: provider_service(),
        data_protector: InMemoryDataProtector::new(),
    })
    .with_runtime_key_ring(provider);

    let first = service.load_signing_key().await.unwrap();
    let second = service.load_signing_key().await.unwrap();
    assert_eq!(first, second);
}

#[tokio::test]
pub(super) async fn id_token_key_selection_uses_client_algorithm_and_published_binding() {
    let rsa = key_for_algorithm("RS256");
    let ec = key_for_algorithm("ES256");
    let rsa_binding = key_jwk_binding(&rsa, "RS256", Uuid::new_v4());
    let ec_binding = key_jwk_binding(&ec, "ES256", Uuid::new_v4());
    let user_oid = Uuid::new_v4();
    let mut service =
        fixtures::build_token_service(Arc::new(MockGrantArtifactRepository::new()), user_oid);
    use_keys(
        &mut service.crypto,
        vec![rsa, ec],
        vec![rsa_binding, ec_binding.clone()],
    );

    let (kid, _, alg) = service
        .load_configured_signing_key(Some(&[JwsAlgorithm::Asymmetric(
            JwaSigningAlgorithm::Es256,
        )]))
        .await
        .unwrap();
    assert_eq!(
        kid,
        identity_domain::protocol::identifier::key_id(ec_binding.oid)
    );
    assert_eq!(alg.as_str(), "ES256");
    let (_, _, fallback_alg) = service
        .load_configured_signing_key(Some(&[
            JwsAlgorithm::Asymmetric(JwaSigningAlgorithm::Es384),
            JwsAlgorithm::Asymmetric(JwaSigningAlgorithm::Es256),
        ]))
        .await
        .unwrap();
    assert_eq!(fallback_alg.as_str(), "ES256");
    assert!(
        service
            .load_configured_signing_key(Some(&[JwsAlgorithm::Asymmetric(
                JwaSigningAlgorithm::Es384,
            )]))
            .await
            .is_err(),
        "the OP must not silently sign with another algorithm"
    );
}

#[tokio::test]
pub(super) async fn access_token_key_follows_its_own_algorithm_or_else_the_id_token() {
    let rsa = key_for_algorithm("RS256");
    let ec = key_for_algorithm("ES256");
    let rsa_binding = key_jwk_binding(&rsa, "RS256", Uuid::new_v4());
    let ec_binding = key_jwk_binding(&ec, "ES256", Uuid::new_v4());
    let mut service =
        fixtures::build_token_service(Arc::new(MockGrantArtifactRepository::new()), Uuid::new_v4());
    use_keys(
        &mut service.crypto,
        vec![rsa, ec],
        vec![rsa_binding, ec_binding],
    );
    let client_with = |id_token: Option<&str>, access_token: Option<&str>| {
        let algorithms = |alg: Option<&str>| alg.map(|alg| vec![alg.parse().unwrap()]);
        let mut metadata = test_metadata(None, None);
        metadata.id_token_signed_response_algs = algorithms(id_token);
        metadata.settings.access_token_signed_response_algs =
            algorithms(access_token).unwrap_or_default();
        OpenIdConnectClient::new(
            test_client(ClientOid::generate()),
            metadata,
            test_platforms(),
            test_scopes(),
        )
        .unwrap()
    };
    let access_alg = |client: OpenIdConnectClient| {
        let service = &service;
        async move {
            service
                .load_access_token_signing_key(&client)
                .await
                .unwrap()
                .2
                .as_str()
                .to_owned()
        }
    };

    // Without its own choice the access token matches the ID Token.
    assert_eq!(access_alg(client_with(Some("ES256"), None)).await, "ES256");
    assert_eq!(access_alg(client_with(Some("RS256"), None)).await, "RS256");
    // Its own choice wins, whatever the ID Token uses.
    assert_eq!(
        access_alg(client_with(Some("RS256"), Some("ES256"))).await,
        "ES256"
    );
}

#[tokio::test]
pub(super) async fn require_auth_time_never_invents_an_authentication_timestamp() {
    let user_oid = Uuid::new_v4();
    let user = test_user(user_oid);
    let service =
        fixtures::build_token_service(Arc::new(MockGrantArtifactRepository::new()), user_oid);
    let mut metadata = test_metadata(None, None);
    metadata.require_auth_time = Some(true);
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::generate()),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap();
    let issuer = "https://identity.example.com".parse().unwrap();

    assert!(
        service
            .sign_id_token(crate::openid_connect::signing::IdTokenJwtInput {
                key_id: "unused",
                private_key_pem: "unused",
                alg: "RS256".parse().unwrap(),
                issuer: &issuer,
                audience: "client",
                client: &client,
                user: &user,
                nonce: None,
                auth_time: None,
                acr: None,
                amr: &[],
                access_token: None,
                code: None,
                protected_session_id: None,
                standard_claims_scope: None,
                claims_request: None,
            })
            .await
            .is_err()
    );
}

#[tokio::test]
pub(super) async fn signed_user_info_stamps_iat_in_whole_seconds() {
    let key = key_for_algorithm("RS256");
    let public_key = match &key.data {
        KeyData::Asymmetric(data) => data.public_key.clone(),
        KeyData::Symmetric(_) => unreachable!("test signing key must be asymmetric"),
    };
    let user_oid = Uuid::new_v4();
    let service = user_info_service_with_client_repo(
        Arc::new(mock_grant_artifact_repo()),
        key,
        user_oid,
        provider_service(),
        Arc::new(UserInfoAlgorithmClientRepository {
            algorithm: JwaSigningAlgorithm::Rs256,
        }),
    );

    let token = service
        .sign_user_info(
            Uuid::new_v4(),
            &UserInfoClaims::new(identity_domain::protocol::identifier::user_subject(
                user_oid,
            )),
        )
        .await
        .unwrap()
        .expect("the client asked for a signed response");
    let payload = decode_jwt_with_alg(&token, &public_key, "RS256");

    // RFC 7519 allows fractional NumericDates, but many RP libraries reject them.
    assert!(
        payload.claim("iat").is_some_and(Value::is_u64),
        "{:?}",
        payload.claim("iat")
    );
}

pub(super) fn key_data_algorithm(key: &KeyWithMaterial) -> String {
    match &key.data {
        KeyData::Asymmetric(data) => data
            .certificate
            .clone()
            .unwrap_or_else(|| "RS256".to_owned()),
        KeyData::Symmetric(_) => "RS256".to_owned(),
    }
}

pub(super) fn user_info_service_with_provider(
    repo: Arc<MockGrantArtifactRepository>,
    key: KeyWithMaterial,
    user_oid: Uuid,
    provider: Arc<OpenIdProviderService>,
) -> UserInfoService {
    user_info_service_with_client_repo(
        repo,
        key,
        user_oid,
        provider,
        Arc::new(InMemoryClientRepository),
    )
}

pub(super) fn user_info_service_with_client_repo(
    repo: Arc<MockGrantArtifactRepository>,
    key: KeyWithMaterial,
    user_oid: Uuid,
    provider: Arc<OpenIdProviderService>,
    client_repo: Arc<dyn ClientRepository>,
) -> UserInfoService {
    let binding = key_jwk_binding(
        &key,
        &key_data_algorithm(&key),
        key.descriptor.oid.as_uuid(),
    );
    UserInfoService::new(UserInfoServiceDependencies {
        user_repo: Arc::new(InMemoryUserRepository {
            user: test_user(user_oid),
        }),
        client_repo,
        credential_repo: Arc::new(cred_repo_with(vec![])),
        grant_artifact_repo: repo,
        key_service: Arc::new(
            AsymmetricKeyService::new(
                Arc::new(key_repo_with_keys_and_bindings(
                    vec![key.clone()],
                    vec![binding.clone()],
                )),
                Arc::new(TestAsymmetricKeyGenerator),
                test_key_jwk_generator(),
            )
            .with_runtime_key_ring(opened_key_ring(&[key], &[binding])),
        ),
        provider_service: provider,
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        data_protector: InMemoryDataProtector::new(),
    })
}

pub(super) fn user_info_service_with_key(
    repo: Arc<MockGrantArtifactRepository>,
    key: KeyWithMaterial,
    user_oid: Uuid,
) -> UserInfoService {
    user_info_service_with_provider(repo, key, user_oid, provider_service())
}

pub(super) fn test_user(user_oid: Uuid) -> User {
    User {
        oid: UserOid::from_uuid(user_oid),
        version: Uuid::new_v4(),
        email: "alg@example.com".to_string(),
        email_normalized: "alg@example.com".to_string(),
        name: "Alg User".to_string(),
        name_normalized: "alg user".to_string(),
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

#[test]
pub(super) fn expected_at_hash_uses_sha256_for_256_bit_algs() {
    let token = "access-token";
    let digest = Sha256::digest(token.as_bytes());

    assert_eq!(
        expected_at_hash_for_alg(token, "RS256"),
        URL_SAFE_NO_PAD.encode(&digest[..16])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "PS256"),
        URL_SAFE_NO_PAD.encode(&digest[..16])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "ES256K"),
        URL_SAFE_NO_PAD.encode(&digest[..16])
    );
}

#[test]
pub(super) fn expected_at_hash_uses_sha384_for_384_bit_algs() {
    let token = "access-token";
    let digest = Sha384::digest(token.as_bytes());

    assert_eq!(
        expected_at_hash_for_alg(token, "RS384"),
        URL_SAFE_NO_PAD.encode(&digest[..24])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "PS384"),
        URL_SAFE_NO_PAD.encode(&digest[..24])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "ES384"),
        URL_SAFE_NO_PAD.encode(&digest[..24])
    );
}

#[test]
pub(super) fn expected_at_hash_uses_sha512_for_512_bit_and_eddsa_algs() {
    let token = "access-token";
    let digest = Sha512::digest(token.as_bytes());

    assert_eq!(
        expected_at_hash_for_alg(token, "RS512"),
        URL_SAFE_NO_PAD.encode(&digest[..32])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "PS512"),
        URL_SAFE_NO_PAD.encode(&digest[..32])
    );
    assert_eq!(
        expected_at_hash_for_alg(token, "EdDSA"),
        URL_SAFE_NO_PAD.encode(&digest[..32])
    );
}

#[test]
pub(super) fn key_jwk_binding_uses_ec_shape_for_es256_keys() {
    let key = key_for_algorithm("ES256");
    let binding = key_jwk_binding(&key, "ES256", Uuid::new_v4());
    let jwk = to_value(PublicJwkWire::from(binding.jwk)).unwrap();

    assert_eq!(jwk["kty"], json!("EC"));
    assert_eq!(jwk["crv"], json!("P-256"));
    assert_eq!(jwk["alg"], json!("ES256"));
    assert_eq!(jwk["use"], json!("sig"));
    assert!(jwk.get("x").is_some());
    assert!(jwk.get("y").is_some());
}

#[test]
pub(super) fn key_jwk_binding_uses_okp_shape_for_eddsa_keys() {
    let key = key_for_algorithm("EdDSA");
    let binding = key_jwk_binding(&key, "EdDSA", Uuid::new_v4());
    let jwk = to_value(PublicJwkWire::from(binding.jwk)).unwrap();

    assert_eq!(jwk["kty"], json!("OKP"));
    assert_eq!(jwk["crv"], json!("Ed25519"));
    assert_eq!(jwk["alg"], json!("EdDSA"));
    assert_eq!(jwk["use"], json!("sig"));
    assert!(jwk.get("x").is_some());
}

#[tokio::test]
async fn validate_principal_access_token_honors_configured_elevated_lifetime() {
    let user_oid = Uuid::new_v4();
    let repo = Arc::new(fixtures::mock_grant_artifact_repo());
    let key = key_for_algorithm("RS256");
    let token_service = build_token_service_with_key(repo.clone(), key.clone(), user_oid);

    let custom_provider = Arc::new(
        crate::openid_connect::tests::fixtures::provider::test_provider(
            crate::openid_connect::provider::OpenIdProviderSettings {
                app: crate::setting::Setting::fixed(crate::setting::AppSettings {
                    domain: Some("https://identity.example.com".to_string()),
                    ..Default::default()
                }),
                installation: crate::setting::Setting::fixed(
                    crate::install::settings::InstallationSettings {
                        initialized: true,
                        initialized_at: Some(Timestamp::now()),
                    },
                ),
                session: crate::setting::Setting::fixed(
                    crate::authentication::settings::SessionSettings {
                        elevated_authentication_lifetime_minutes: 5,
                        ..Default::default()
                    },
                ),
                ..Default::default()
            },
        ),
    );
    let user_info = user_info_service_with_provider(
        repo.clone(),
        key.clone(),
        user_oid,
        custom_provider.clone(),
    )
    .with_session_repo(sessions_with(
        identity_domain::user::UserOid::from_uuid(user_oid),
        Some(identity_domain::authentication::AuthenticationContextClass::MultiFactor),
        &["pwd", "otp"],
    ));

    let private_key_pem = match &key.data {
        KeyData::Asymmetric(data) => data.private_key.clone(),
        KeyData::Symmetric(_) => panic!("expected asymmetric key"),
    };
    let issuer = custom_provider.issuer().unwrap();
    let client = InMemoryClientRepository
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let user = test_user(user_oid);
    let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());
    let subject = identity_domain::protocol::identifier::user_subject(user_oid);
    let key_id = Uuid::from(key.descriptor.oid).to_string();

    let session_oid = identity_domain::authentication::SessionOid::generate();
    let access_token_data = || {
        ClientAuthorizationData::AccessToken(identity_domain::oauth_grant::AccessTokenData {
            resources: Vec::new(),
            scope: "openid profile".to_owned(),
            user_oid: Some(UserOid::from_uuid(user_oid)),
            principal: identity_domain::oauth_grant::AccessTokenPrincipal::User,
            session_oid: Some(session_oid),
            protected_session_id: None,
            authorization_code_oid: None,
            refresh_token_oid: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
            claims: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        })
    };
    let expired_at = Timestamp::now() + SignedDuration::from_mins(30);
    let expired_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            access_token_data(),
            expired_at,
        )
        .await
        .unwrap();
    let fresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            access_token_data(),
            expired_at,
        )
        .await
        .unwrap();

    let amr = vec!["pwd".to_owned(), "otp".to_owned()];
    let sign_for = |record_oid: identity_domain::oauth_grant::ClientAuthorizationOid,
                    minutes_ago: i64| {
        let auth_time =
            Some((Timestamp::now() - SignedDuration::from_mins(minutes_ago)).as_second());
        let (token_service, issuer, client_id, subject) =
            (&token_service, &issuer, &client_id, &subject);
        let (key_id, private_key_pem, client, user, amr) =
            (&key_id, &private_key_pem, &client, &user, &amr);
        async move {
            token_service
                .issue_access_token(crate::openid_connect::signing::AccessTokenJwtInput {
                    resources: &[],
                    token_oid: identity_domain::oauth_grant::AccessTokenOid::from_uuid(
                        record_oid.as_uuid(),
                    ),
                    key_id,
                    private_key_pem,
                    alg: JwaSigningAlgorithm::Rs256,
                    issuer,
                    audience: client_id,
                    client_id,
                    subject,
                    principal: identity_domain::oauth_grant::AccessTokenPrincipal::User,
                    client,
                    user: Some(user),
                    protected_session_id: None,
                    scope: "openid profile",
                    auth_time,
                    acr: Some(
                        identity_domain::authentication::AuthenticationContextClass::MultiFactor,
                    ),
                    amr,
                })
                .await
                .unwrap()
        }
    };
    let stale_elevated_token = sign_for(expired_record.oid, 10).await;
    let fresh_elevated_token = sign_for(fresh_record.oid, 2).await;

    let stale_claims = user_info
        .validate_principal_access_token(&stale_elevated_token)
        .await
        .unwrap();
    assert_eq!(
        stale_claims.acr,
        Some(identity_domain::authentication::AuthenticationContextClass::SingleFactor)
    );

    let fresh_claims = user_info
        .validate_principal_access_token(&fresh_elevated_token)
        .await
        .unwrap();
    assert_eq!(
        fresh_claims.acr,
        Some(identity_domain::authentication::AuthenticationContextClass::MultiFactor)
    );
}

#[tokio::test]
async fn validate_principal_access_token_rejects_revoked_management_role() {
    use identity_domain::authorization::ManagementScope;

    let repo = Arc::new(mock_grant_artifact_repo());
    let key = key_for_algorithm("RS256");
    let user_oid = Uuid::new_v4();
    let management = TestManagementAuthorityRepository::shared(&[ManagementScope::UsersRead]);
    let mut token_service = build_token_service_with_key(repo.clone(), key.clone(), user_oid);
    token_service.client_repo = Arc::new(AssignedScopesClientRepository {
        scopes: vec!["user.read".to_owned()],
    });
    let binding = key_jwk_binding(
        &key,
        &key_data_algorithm(&key),
        key.descriptor.oid.as_uuid(),
    );
    let user_info = UserInfoService::new(UserInfoServiceDependencies {
        user_repo: Arc::new(InMemoryUserRepository {
            user: test_user(user_oid),
        }),
        client_repo: Arc::new(AssignedScopesClientRepository {
            scopes: vec!["user.read".to_owned()],
        }),
        credential_repo: Arc::new(cred_repo_with(vec![])),
        grant_artifact_repo: repo.clone(),
        key_service: Arc::new(AsymmetricKeyService::new(
            Arc::new(key_repo_with_keys_and_bindings(
                vec![key.clone()],
                vec![binding],
            )),
            Arc::new(TestAsymmetricKeyGenerator),
            test_key_jwk_generator(),
        )),
        provider_service: provider_service(),
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        authority_repo: Arc::new(
            TestAuthorityQueryRepository::default().with_management(management.clone()),
        ),
        data_protector: InMemoryDataProtector::new(),
    });

    let client = AssignedScopesClientRepository {
        scopes: vec!["user.read".to_owned()],
    }
    .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
    .await
    .unwrap()
    .unwrap();
    let user = test_user(user_oid);
    let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());
    let subject = identity_domain::protocol::identifier::user_subject(user_oid);
    let issuer = provider_service().issuer().unwrap();
    let private_key_pem = match &key.data {
        KeyData::Asymmetric(data) => data.private_key.clone(),
        KeyData::Symmetric(_) => unreachable!(),
    };
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AccessToken(identity_domain::oauth_grant::AccessTokenData {
                resources: vec![identity_domain::protocol::API_RESOURCE.to_owned()],
                scope: "user.read".to_owned(),
                user_oid: Some(UserOid::from_uuid(user_oid)),
                principal: identity_domain::oauth_grant::AccessTokenPrincipal::User,
                session_oid: Some(identity_domain::authentication::SessionOid::generate()),
                protected_session_id: None,
                authorization_code_oid: None,
                refresh_token_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
                claims: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
            }),
            Timestamp::now() + SignedDuration::from_mins(30),
        )
        .await
        .unwrap();
    let token = token_service
        .issue_access_token(crate::openid_connect::signing::AccessTokenJwtInput {
            resources: &[identity_domain::protocol::API_RESOURCE.to_owned()],
            token_oid: identity_domain::oauth_grant::AccessTokenOid::from_uuid(
                record.oid.as_uuid(),
            ),
            key_id: &Uuid::from(key.descriptor.oid).to_string(),
            private_key_pem: &private_key_pem,
            alg: JwaSigningAlgorithm::Rs256,
            issuer: &issuer,
            audience: identity_domain::protocol::API_RESOURCE,
            client_id: &client_id,
            subject: &subject,
            principal: identity_domain::oauth_grant::AccessTokenPrincipal::User,
            client: &client,
            user: Some(&user),
            protected_session_id: None,
            scope: "user.read",
            auth_time: None,
            acr: None,
            amr: &[],
        })
        .await
        .unwrap();

    assert!(
        user_info
            .validate_principal_access_token(&token)
            .await
            .is_ok()
    );

    management.set_permissions(&[]);
    let err = user_info
        .validate_principal_access_token(&token)
        .await
        .expect_err("token with zero usable scopes must be rejected");
    assert_eq!(
        err.code(),
        crate::error::codes::openid_connect::OpenIdConnectErrorCode::InvalidToken.code()
    );
}
