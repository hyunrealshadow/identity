use std::time::{Duration as TimeDuration, SystemTime};

use identity_domain::client::{ClientAssertionType, OpenIdConnectClientSettings};
use identity_domain::protocol::TokenEndpointAuthMethod;
use jiff::SignedDuration;

use crate::{
    error::{code::AppErrorCode, codes::token::TokenErrorCode},
    openid_connect::{
        client_authentication::{ClientAuthenticator, ClientAuthenticatorDependencies},
        tests::fixtures::client::ConfiguredClientRepository,
    },
};

use super::fixtures::*;
use super::*;

/// Builds the authenticator under test with an explicit credential set.
fn authenticator(
    client_repo: Arc<dyn ClientRepository>,
    credentials: Vec<ClientCredentialRecord>,
) -> ClientAuthenticator {
    ClientAuthenticator::new(ClientAuthenticatorDependencies {
        sealer: crate::secret::testing::test_sealer(),
        client_repo,
        credential_repo: Arc::new(cred_repo_with(credentials)),
        provider_service: provider_service(),
    })
}

#[tokio::test]
async fn par_accepts_issuer_token_and_par_assertion_audiences_without_weakening_token_authentication()
 {
    let service = authenticator(
        Arc::new(AuthMethodClientRepository {
            method: "client_secret_jwt",
            signing_alg: None,
        }),
        vec![secret_credential(CLIENT_SECRET_JWT_SECRET)],
    );
    let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());
    for audience in [
        "https://identity.example.com/",
        "https://identity.example.com/oauth2/token",
        "https://identity.example.com/oauth2/par",
    ] {
        let assertion =
            build_client_secret_assertion(CLIENT_SECRET_JWT_SECRET, &client_id, audience);
        assert!(
            service
                .authenticate_client_for_par(
                    &client_id,
                    None,
                    false,
                    Some(ClientAssertionType::JwtBearer),
                    Some(&assertion)
                )
                .await
                .is_ok()
        );
        let normal = service
            .authenticate_client(
                &client_id,
                None,
                false,
                Some(ClientAssertionType::JwtBearer),
                Some(&assertion),
            )
            .await;
        assert_eq!(normal.is_ok(), !audience.ends_with("/par"));
    }
    let assertion = build_client_secret_assertion(
        CLIENT_SECRET_JWT_SECRET,
        &client_id,
        "https://other.example.com/",
    );
    assert_eq!(
        service
            .authenticate_client_for_par(
                &client_id,
                None,
                false,
                Some(ClientAssertionType::JwtBearer),
                Some(&assertion)
            )
            .await
            .unwrap_err()
            .code(),
        TokenErrorCode::AssertionAudMismatch.code()
    );
}

fn secret_credential(secret: &str) -> ClientCredentialRecord {
    crate::client::credential::sealed_secret_record(
        ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(Uuid::nil()),
            kind: ClientCredentialType::ClientSecret,
            hint: "token".to_owned(),
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        secret.to_owned(),
    )
}

fn public_key_credential(public_key: String) -> ClientCredentialRecord {
    ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(Uuid::nil()),
            kind: ClientCredentialType::ClientPublicKey,
            hint: "private_key_jwt".to_owned(),
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientPublicKey {
            public_key,
            jwk: None,
        },
    }
}

/// Signs a client assertion with the client's key, mirroring what a client
/// library does for `private_key_jwt`.
fn sign_assertion(private_key: &str, client_id: &str, with_expiry: bool) -> String {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    let now = SystemTime::now();
    payload.set_issuer(client_id);
    payload.set_subject(client_id);
    payload.set_audience(vec!["https://identity.example.com/oauth2/token"]);
    payload.set_issued_at(&now);
    if with_expiry {
        payload.set_expires_at(&(now + TimeDuration::from_secs(300)));
    }
    payload.set_jwt_id(Uuid::new_v4().to_string());

    jwt::encode_with_signer(
        &payload,
        &header,
        &*RS256.signer_from_pem(private_key.as_bytes()).unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn authenticate_client_enforces_secret_transport_method() {
    let basic = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![secret_credential("secret-123")],
    );
    let post = authenticator(
        Arc::new(AuthMethodClientRepository {
            method: "client_secret_post",
            signing_alg: None,
        }),
        vec![secret_credential("secret-123")],
    );
    let client_id = "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA";
    assert!(
        basic
            .authenticate_client(client_id, Some("secret-123"), false, None, None)
            .await
            .is_err()
    );
    assert!(
        post.authenticate_client(client_id, Some("secret-123"), true, None, None)
            .await
            .is_err()
    );
    assert!(
        post.authenticate_client(client_id, Some("secret-123"), false, None, None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn authenticate_client_secret_jwt_accepts_hs256_assertion() {
    let service = authenticator(
        Arc::new(AuthMethodClientRepository {
            method: "client_secret_jwt",
            signing_alg: None,
        }),
        vec![secret_credential(CLIENT_SECRET_JWT_SECRET)],
    );
    let assertion = build_client_secret_assertion(
        CLIENT_SECRET_JWT_SECRET,
        "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
        "https://identity.example.com/",
    );

    let result = service
        .authenticate_client(
            "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
            None,
            false,
            Some(ClientAssertionType::JwtBearer),
            Some(&assertion),
        )
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn authenticate_client_secret_jwt_uses_registered_signing_algorithm() {
    let service = authenticator(
        Arc::new(AuthMethodClientRepository {
            method: "client_secret_jwt",
            signing_alg: Some("HS384"),
        }),
        vec![secret_credential(CLIENT_SECRET_JWT_SECRET)],
    );
    let assertion = build_client_secret_assertion_with_algorithm(
        CLIENT_SECRET_JWT_SECRET,
        "HS384",
        "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
        "https://identity.example.com/",
    );

    let result = service
        .authenticate_client(
            "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
            None,
            false,
            Some(ClientAssertionType::JwtBearer),
            Some(&assertion),
        )
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn authenticate_client_secret_jwt_rejects_unregistered_signing_algorithm() {
    let service = authenticator(
        Arc::new(AuthMethodClientRepository {
            method: "client_secret_jwt",
            signing_alg: Some("HS384"),
        }),
        vec![secret_credential(CLIENT_SECRET_JWT_SECRET)],
    );
    let assertion = build_client_secret_assertion_with_algorithm(
        CLIENT_SECRET_JWT_SECRET,
        "HS256",
        "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
        "https://identity.example.com/",
    );

    let error = service
        .authenticate_client(
            "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
            None,
            false,
            Some(ClientAssertionType::JwtBearer),
            Some(&assertion),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24039);
}

#[tokio::test]
async fn authenticate_private_key_jwt_accepts_signed_assertion() {
    let rsa = RsaKeyPair::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.to_traditional_pem_private_key()).unwrap();
    let public_key = String::from_utf8(rsa.to_pem_public_key()).unwrap();
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![public_key_credential(public_key)],
    );
    let assertion = sign_assertion(&private_key, "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", true);

    let result = service
        .authenticate_private_key_jwt("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", &assertion)
        .await;

    assert!(result.is_ok());
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn authenticate_private_key_jwt_rejects_none_algorithm() {
    let service = authenticator(Arc::new(InMemoryClientRepository), vec![]);
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    payload.set_issuer("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA");
    payload.set_subject("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA");
    let assertion = jwt::encode_unsecured(&payload, &header).unwrap();

    let error = service
        .authenticate_private_key_jwt("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", &assertion)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24039);
}

#[tokio::test]
async fn authenticate_private_key_jwt_rejects_wrong_subject() {
    let rsa = RsaKeyPair::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.to_traditional_pem_private_key()).unwrap();
    let public_key = String::from_utf8(rsa.to_pem_public_key()).unwrap();
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![public_key_credential(public_key)],
    );
    let assertion = sign_assertion(&private_key, "11111111-1111-1111-1111-111111111111", true);

    let result = service
        .authenticate_private_key_jwt("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", &assertion)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn authenticate_private_key_jwt_rejects_missing_exp() {
    let rsa = RsaKeyPair::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.to_traditional_pem_private_key()).unwrap();
    let public_key = String::from_utf8(rsa.to_pem_public_key()).unwrap();
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![public_key_credential(public_key)],
    );
    let assertion = sign_assertion(&private_key, &Uuid::nil().to_string(), false);

    let result = service
        .authenticate_private_key_jwt(&Uuid::nil().to_string(), &assertion)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn authenticate_client_rejects_unauthenticated_confidential_client() {
    let service = authenticator(Arc::new(InMemoryClientRepository), vec![]);

    let error = service
        .authenticate_client("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", None, false, None, None)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24031);
}

#[tokio::test]
async fn authenticate_client_accepts_registered_public_client() {
    let service = authenticator(Arc::new(RegisteredPublicClientRepository), vec![]);

    let client_oid = service
        .authenticate_client("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", None, false, None, None)
        .await
        .unwrap();

    assert_eq!(client_oid, Uuid::nil());
}

#[tokio::test]
async fn mixed_client_accepts_public_and_confidential_proofs_without_downgrade() {
    let service = authenticator(
        Arc::new(MixedClientRepository),
        vec![secret_credential("secret-123")],
    );
    let client_id = "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        service
            .authenticate_client(client_id, None, false, None, None)
            .await
            .unwrap(),
        Uuid::nil()
    );
    assert_eq!(
        service
            .authenticate_client(client_id, Some("secret-123"), true, None, None)
            .await
            .unwrap(),
        Uuid::nil()
    );
    assert_eq!(
        service
            .authenticate_client(client_id, Some("wrong"), true, None, None)
            .await
            .unwrap_err()
            .code(),
        TokenErrorCode::ClientCredentialsInvalid.code()
    );
}

#[tokio::test]
async fn authenticate_client_rejects_secret_for_registered_public_client() {
    let service = authenticator(
        Arc::new(RegisteredPublicClientRepository),
        vec![secret_credential("secret-123")],
    );

    let error = service
        .authenticate_client(
            "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
            Some("secret-123"),
            true,
            None,
            None,
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24031);
}

#[tokio::test]
async fn authenticate_client_request_rejects_confidential_client_without_credentials() {
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![secret_credential("secret-123")],
    );

    let error = service
        .authenticate_client_request("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", None, false, None, None)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24031);
}

#[tokio::test]
async fn authenticate_client_request_accepts_registered_public_client() {
    let service = authenticator(Arc::new(RegisteredPublicClientRepository), vec![]);

    let client = service
        .authenticate_client_request("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", None, false, None, None)
        .await
        .unwrap();

    assert_eq!(client.client().oid, ClientOid::from_uuid(Uuid::nil()));
}

#[tokio::test]
async fn authenticate_client_request_accepts_confidential_client_with_secret() {
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![secret_credential("secret-123")],
    );

    let client = service
        .authenticate_client_request(
            "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
            Some("secret-123"),
            true,
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(client.client().oid, ClientOid::from_uuid(Uuid::nil()));
}

#[tokio::test]
async fn authenticate_private_key_jwt_accepts_es256_signed_assertion() {
    let key = key_data_for_algorithm("ES256");
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![public_key_credential(key.public_key.clone())],
    );
    let assertion = build_client_assertion_with_algorithm(
        &key.private_key,
        "ES256",
        "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
        "https://identity.example.com/",
    );

    let result = service
        .authenticate_private_key_jwt("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", &assertion)
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn authenticate_private_key_jwt_accepts_eddsa_signed_assertion() {
    let key = key_data_for_algorithm("EdDSA");
    let service = authenticator(
        Arc::new(InMemoryClientRepository),
        vec![public_key_credential(key.public_key.clone())],
    );
    let assertion = build_client_assertion_with_algorithm(
        &key.private_key,
        "EdDSA",
        "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA",
        "https://identity.example.com/",
    );

    let result = service
        .authenticate_private_key_jwt("Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA", &assertion)
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn public_flow_switch_blocks_none_but_preserves_confidential_authentication() {
    for methods in [
        vec![TokenEndpointAuthMethod::None],
        vec![
            TokenEndpointAuthMethod::None,
            TokenEndpointAuthMethod::ClientSecretBasic,
        ],
    ] {
        let mixed = methods.len() > 1;
        let service = authenticator(
            Arc::new(ConfiguredClientRepository {
                settings: OpenIdConnectClientSettings::default(),
                methods,
            }),
            vec![secret_credential("secret-123")],
        );
        let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());
        assert_eq!(
            service
                .authenticate_client(&client_id, None, false, None, None)
                .await
                .unwrap_err()
                .code(),
            24031,
        );
        assert_eq!(
            service
                .authenticate_client_request(&client_id, None, false, None, None)
                .await
                .unwrap_err()
                .code(),
            24031,
        );
        let secret_auth = service
            .authenticate_client(&client_id, Some("secret-123"), true, None, None)
            .await;
        assert_eq!(secret_auth.is_ok(), mixed);
    }
}

#[tokio::test]
async fn rejected_client_secret_is_audited_for_that_client_only() {
    let client_id = "Q2xpZW50OgAAAAAAAAAAAAAAAAAAAAA";
    let client_oid = identity_domain::protocol::identifier::parse_client_id(client_id).unwrap();
    let credentials = vec![secret_credential("secret-123")];
    let mut credential_repo =
        crate::openid_connect::tests::fixtures::mocks::MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(credentials.clone()));
    credential_repo
        .expect_record_authentication_failure()
        .withf(move |oid| *oid == ClientOid::from_uuid(client_oid))
        .times(1)
        .returning(|_| Ok(()));
    let authenticator = ClientAuthenticator::new(ClientAuthenticatorDependencies {
        sealer: crate::secret::testing::test_sealer(),
        client_repo: Arc::new(InMemoryClientRepository),
        credential_repo: Arc::new(credential_repo),
        provider_service: provider_service(),
    });

    let wrong = authenticator
        .authenticate_client(client_id, Some("wrong"), true, None, None)
        .await
        .unwrap_err();
    assert_eq!(
        wrong.code(),
        TokenErrorCode::ClientCredentialsInvalid.code()
    );
    // A secret sent by an unregistered transport is a request error, not a
    // rejected credential.
    assert!(
        authenticator
            .authenticate_client(client_id, Some("secret-123"), false, None, None)
            .await
            .is_err()
    );
    assert!(
        authenticator
            .authenticate_client(client_id, Some("secret-123"), true, None, None)
            .await
            .is_ok()
    );
}
