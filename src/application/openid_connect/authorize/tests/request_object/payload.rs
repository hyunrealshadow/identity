use crate::openid_connect::tests::fixtures::{
    rbac::{TestManagementAuthorityRepository, TestRbacRepository},
    scope_catalog::TestScopeCatalog,
    sessions::own_sessions,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde_json::{json, to_vec};

use crate::{
    error::{code::AppErrorCode, codes::authorize::AuthorizeErrorCode},
    openid_connect::{
        authorize::tests::fixtures::repositories::{
            ClientAuthorizationState, mock_grant_artifact_repo_with_state,
            mock_user_consent_repo_with_state,
        },
        remote::test_remote_fetcher,
        tests::fixtures::{
            client::{test_client, test_metadata, test_platforms, test_scopes},
            mocks::MockClientCredentialRepository,
        },
    },
};

use crate::openid_connect::authorize::tests::fixtures::*;
use crate::openid_connect::authorize::tests::*;

#[tokio::test]
async fn parse_request_object_payload_preserves_registered_claims() {
    let (private_key, public_key) = signing_keypair();
    let service = authorize_service_with_public_key(public_key);
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();
    let now = Timestamp::now().as_second();
    let jwt = signed_request_object(
        &private_key,
        [
            ("response_type", json!("code")),
            (
                "client_id",
                json!(identity_domain::openid_connect::identifier::client_id(
                    TEST_CLIENT_ID
                )),
            ),
            ("redirect_uri", json!("https://client.example.com/callback")),
            ("scope", json!("openid profile")),
            (
                "iss",
                json!(identity_domain::openid_connect::identifier::client_id(
                    TEST_CLIENT_ID
                )),
            ),
            ("aud", json!("https://identity.example.com/")),
            ("exp", json!(now + 300)),
            ("nbf", json!(now - 10)),
        ],
    );

    let parsed = service
        .parse_request_object_payload(&client, &jwt)
        .await
        .unwrap();

    assert_eq!(
        parsed["iss"],
        json!(identity_domain::openid_connect::identifier::client_id(
            TEST_CLIENT_ID
        ))
    );
    assert_eq!(parsed["aud"], json!("https://identity.example.com/"));
    assert_eq!(parsed["exp"], json!(now + 300));
    assert_eq!(parsed["nbf"], json!(now - 10));
    for forbidden in ["request", "request_uri"] {
        let nested = signed_request_object(
            &private_key,
            [
                (
                    "client_id",
                    json!(identity_domain::openid_connect::identifier::client_id(
                        TEST_CLIENT_ID
                    )),
                ),
                (forbidden, json!("nested")),
            ],
        );
        assert_eq!(
            service
                .parse_request_object_payload(&client, &nested)
                .await
                .unwrap_err()
                .code(),
            AuthorizeErrorCode::RequestObjectPayloadInvalid.code()
        );
    }
}

#[cfg(feature = "allow-none-alg")]
#[tokio::test]
async fn parse_unsecured_request_object_is_accepted() {
    let service = AuthorizeService::new(AuthorizeServiceDependencies {
        scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
        session_repo: own_sessions(),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(empty_cred_repo()),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    });
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");

    let mut payload = JwtPayload::new();
    payload
        .set_claim("scope", Some(json!("openid email")))
        .unwrap();
    payload
        .set_claim("state", Some(json!("request-state")))
        .unwrap();

    let jwt = jwt::encode_unsecured(&payload, &header).unwrap();
    let result = service.parse_request_object_payload(&client, &jwt).await;

    assert!(result.is_ok());
    let parsed = result.unwrap();
    assert_eq!(parsed["scope"], "openid email");
    assert_eq!(parsed["state"], "request-state");
}

#[cfg(feature = "allow-none-alg")]
#[tokio::test]
async fn parse_unsecured_request_object_rejects_non_empty_signature() {
    let service = authorize_service_with_public_key(signing_keypair().1);
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    payload.set_claim("scope", Some(json!("openid"))).unwrap();
    let mut token = jwt::encode_unsecured(&payload, &header).unwrap();
    token.push_str("forged-signature");

    let error = service
        .parse_request_object_payload(&client, &token)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23041);
}

#[tokio::test]
async fn parse_rsa_encrypted_signed_request_object() {
    let (client_private_key, client_public_key) = signing_keypair();
    let (encryption_private_key, encryption_public_key) = signing_keypair();
    let kid = Uuid::new_v4().to_string();
    let service = authorize_service_with_request_object_encryption_key(
        client_public_key,
        encryption_private_key,
        encryption_public_key.clone(),
        &kid,
        "RSA-OAEP",
    );
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();
    let inner = signed_request_object(
        &client_private_key,
        [
            (
                "client_id",
                json!(identity_domain::openid_connect::identifier::client_id(
                    TEST_CLIENT_ID
                )),
            ),
            ("scope", json!("openid profile")),
            ("state", json!("encrypted-state")),
        ],
    );
    let mut header = JweHeader::new();
    header.set_algorithm("RSA-OAEP");
    header.set_content_encryption("A128GCM");
    header.set_key_id(&kid);
    header.set_content_type("JWT");
    let encrypter = RSA_OAEP.encrypter_from_pem(&encryption_public_key).unwrap();
    let encrypted = serialize_compact(inner.as_bytes(), &header, &encrypter).unwrap();

    let parsed = service
        .parse_request_object_payload(&client, &encrypted)
        .await
        .unwrap();

    assert_eq!(
        parsed["client_id"],
        identity_domain::openid_connect::identifier::client_id(TEST_CLIENT_ID)
    );
    assert_eq!(parsed["scope"], "openid profile");
    assert_eq!(parsed["state"], "encrypted-state");
}

#[tokio::test]
async fn parse_ecdh_encrypted_signed_request_object() {
    let (client_private_key, client_public_key) = signing_keypair();
    let encryption_key_pair = EcKeyPair::generate(EcCurve::P256).unwrap();
    let encryption_private_key = encryption_key_pair.to_pem_private_key();
    let encryption_public_key = encryption_key_pair.to_pem_public_key();
    let kid = Uuid::new_v4().to_string();
    let service = authorize_service_with_request_object_encryption_key(
        client_public_key,
        encryption_private_key,
        encryption_public_key.clone(),
        &kid,
        "ECDH-ES",
    );
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();
    let inner = signed_request_object(
        &client_private_key,
        [
            (
                "client_id",
                json!(identity_domain::openid_connect::identifier::client_id(
                    TEST_CLIENT_ID
                )),
            ),
            ("scope", json!("openid")),
            ("state", json!("ecdh-state")),
        ],
    );
    let mut header = JweHeader::new();
    header.set_algorithm("ECDH-ES");
    header.set_content_encryption("A256GCM");
    header.set_key_id(&kid);
    header.set_content_type("JWT");
    let encrypter = ECDH_ES.encrypter_from_pem(&encryption_public_key).unwrap();
    let encrypted = serialize_compact(inner.as_bytes(), &header, &encrypter).unwrap();

    let parsed = service
        .parse_request_object_payload(&client, &encrypted)
        .await
        .unwrap();

    assert_eq!(parsed["scope"], "openid");
    assert_eq!(parsed["state"], "ecdh-state");
}

#[tokio::test]
async fn parse_encrypted_request_object_rejects_malformed_protected_header() {
    let service = authorize_service_with_public_key(signing_keypair().1);
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();

    let result = service
        .parse_request_object_payload(&client, "header.encrypted_key.iv.ciphertext.tag")
        .await;

    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), 23023);
}

#[tokio::test]
async fn parse_encrypted_request_object_enforces_registered_alg_and_enc() {
    let service = authorize_service_with_public_key(signing_keypair().1);
    let mut metadata = test_metadata(None, None);
    metadata.request_object_encryption_algs = Some(vec!["RSA-OAEP-256".parse().unwrap()]);
    metadata.request_object_encryption_encs = Some(vec!["A256GCM".parse().unwrap()]);
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(TEST_CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap();
    let protected = URL_SAFE_NO_PAD.encode(
        to_vec(&json!({
            "alg": "RSA-OAEP",
            "enc": "A128GCM"
        }))
        .unwrap(),
    );

    let error = service
        .parse_request_object_payload(&client, &format!("{protected}.key.iv.ciphertext.tag"))
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23061);
}

#[tokio::test]
async fn parse_encrypted_request_object_rejects_unknown_kid() {
    let (client_private_key, client_public_key) = signing_keypair();
    let (encryption_private_key, encryption_public_key) = signing_keypair();
    let service = authorize_service_with_request_object_encryption_key(
        client_public_key,
        encryption_private_key,
        encryption_public_key.clone(),
        &Uuid::new_v4().to_string(),
        "RSA-OAEP",
    );
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(TEST_CLIENT_ID))
        .await
        .unwrap()
        .unwrap();
    let inner = signed_request_object(
        &client_private_key,
        [
            (
                "client_id",
                json!(identity_domain::openid_connect::identifier::client_id(
                    TEST_CLIENT_ID
                )),
            ),
            ("scope", json!("openid")),
        ],
    );
    let mut header = JweHeader::new();
    header.set_algorithm("RSA-OAEP");
    header.set_content_encryption("A128GCM");
    header.set_key_id(Uuid::new_v4().to_string());
    let encrypter = RSA_OAEP.encrypter_from_pem(&encryption_public_key).unwrap();
    let encrypted = serialize_compact(inner.as_bytes(), &header, &encrypter).unwrap();

    let error = service
        .parse_request_object_payload(&client, &encrypted)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23061);
}

#[tokio::test]
async fn parse_rs256_request_object_extracts_payload() {
    let rsa = Rsa::generate(2048).unwrap();
    let private_key = rsa.private_key_to_pem().unwrap();
    let public_key = rsa.public_key_to_pem().unwrap();

    let creds = vec![ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(Uuid::nil()),
            kind: ClientCredentialType::ClientPublicKey,
            hint: "request_object".to_string(),
            expires_at: Some(Timestamp::now()),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientPublicKey {
            public_key: String::from_utf8(public_key).unwrap(),
            jwk: None,
        },
    }];
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(creds.clone()));

    let service = AuthorizeService::new(AuthorizeServiceDependencies {
        scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
        session_repo: own_sessions(),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(credential_repo),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    });

    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    payload
        .set_claim("scope", Some(json!("openid email")))
        .unwrap();
    let signer = RS256.signer_from_pem(&private_key).unwrap();
    let jwt = jwt::encode_with_signer(&payload, &header, &signer).unwrap();

    let parsed = service
        .parse_request_object_payload(&client, &jwt)
        .await
        .unwrap();

    assert_eq!(parsed["scope"], "openid email");
}

#[tokio::test]
async fn parse_request_object_uses_registered_signing_algorithm() {
    let rsa = Rsa::generate(2048).unwrap();
    let private_key = rsa.private_key_to_pem().unwrap();
    let public_key = rsa.public_key_to_pem().unwrap();

    let creds = vec![ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(TEST_CLIENT_ID),
            kind: ClientCredentialType::ClientPublicKey,
            hint: "request_object".to_string(),
            expires_at: Some(Timestamp::now()),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientPublicKey {
            public_key: String::from_utf8(public_key).unwrap(),
            jwk: None,
        },
    }];
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(creds.clone()));
    let service = AuthorizeService::new(AuthorizeServiceDependencies {
        scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
        session_repo: own_sessions(),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(credential_repo),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(Arc::new(
            ClientAuthorizationState::default(),
        ))),
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    });
    let mut metadata = test_metadata(None, None);
    metadata.request_object_signing_algs = Some(vec!["RS384".parse().unwrap()]);
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(TEST_CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap();

    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    payload
        .set_claim("scope", Some(json!("openid email")))
        .unwrap();
    let signer = RS256.signer_from_pem(&private_key).unwrap();
    let jwt = jwt::encode_with_signer(&payload, &header, &signer).unwrap();

    let result = service.parse_request_object_payload(&client, &jwt).await;

    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), 23028);
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn parse_unsecured_request_object_is_rejected_without_allow_none_alg() {
    let service = authorize_service_with_public_key(signing_keypair().1);
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    payload
        .set_claim("scope", Some(json!("openid email")))
        .unwrap();
    let jwt = jwt::encode_unsecured(&payload, &header).unwrap();

    let error = service
        .parse_request_object_payload(&client, &jwt)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 23028);
}

#[tokio::test]
async fn parse_request_object_rejects_missing_alg_header() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let service = authorize_service_with_public_key(signing_keypair().1);
    let client = FoundClientRepository
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(r#"{"scope":"openid"}"#);
    let token = format!("{header}.{payload}.");

    let error = service
        .parse_request_object_payload(&client, &token)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 23028);
}

#[tokio::test]
async fn parse_request_object_rejects_unencrypted_jwt_when_encryption_is_registered() {
    let (private_key, public_key) = signing_keypair();
    let service = authorize_service_with_public_key(public_key);
    let mut metadata = test_metadata(None, None);
    metadata.request_object_encryption_algs = Some(vec!["RSA-OAEP".parse().unwrap()]);
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(TEST_CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap();

    let jwt = signed_request_object(
        &private_key,
        [("scope", json!("openid")), ("state", json!("s1"))],
    );
    let error = service
        .parse_request_object_payload(&client, &jwt)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 23028);
}
