use identity_domain::{
    authentication::SessionOid,
    key::DataProtectionError,
    oauth_grant::ClientAuthorization,
    openid_connect::{ApiScope, ScopeSet},
};
use jiff::SignedDuration;
use serde_json::{Value, from_slice, json};

use super::{RecordingSink, decode_unverified_payload};
use crate::{error::kind::ErrorKind, observability::EventValue, openid_connect::token::TokenType};

use crate::error::code::AppErrorCode;
use crate::openid_connect::token::DataProtector;
use crate::openid_connect::token::tests::fixtures::*;
use crate::openid_connect::token::tests::*;

fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn refresh_token_data(record: ClientAuthorization) -> RefreshTokenData {
    match record.data {
        ClientAuthorizationData::RefreshToken(data) => data,
        _ => panic!("expected refresh token data"),
    }
}

#[tokio::test]
async fn scoped_claims_client_includes_profile_email_claims_in_refreshed_id_token() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let (service, public_key) = build_token_service_with_scoped_claims(repo.clone(), user_oid);

    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access profile email".to_string(),
                nonce: Some("nonce-refresh".to_string()),
                code_challenge: Some(s256_challenge("verifier-refresh")),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: None,
                redirect_uri: "https://client.example.com/callback".to_string(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let initial = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_string()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-refresh".to_string()),
        })
        .await
        .unwrap();

    let refreshed = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: initial.refresh_token.unwrap(),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap();

    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (id_payload, _) =
        jwt::decode_with_verifier(refreshed.id_token.as_ref().unwrap(), &verifier).unwrap();

    assert_eq!(
        id_payload.subject().unwrap(),
        identity_domain::openid_connect::identifier::user_subject(user_oid)
    );
    assert_eq!(
        id_payload.claim(JwtClaimNames::NAME).unwrap(),
        &json!("Alg User")
    );
    assert_eq!(
        id_payload.claim(JwtClaimNames::EMAIL).unwrap(),
        &json!("alg@example.com")
    );
}

#[tokio::test]
async fn exchange_refresh_token_returns_new_access_token() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let sink = Arc::new(RecordingSink::default());
    let service = build_token_service(repo.clone(), user_oid).with_events(sink.clone());

    let refresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access profile".to_string(),
                nonce: Some("nonce-refresh".to_string()),
                code_challenge: Some(s256_challenge("verifier-refresh")),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: None,
                redirect_uri: "https://client.example.com/callback".to_string(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let initial = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_string()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-refresh".to_string()),
        })
        .await
        .unwrap();

    let initial_refresh_token = initial.refresh_token.unwrap();
    let initial_refresh_oid =
        Uuid::from_slice(&STANDARD.decode(&initial_refresh_token).unwrap()).unwrap();

    let refreshed = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: initial_refresh_token.clone(),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap();

    assert!(matches!(refreshed.token_type, TokenType::Bearer));
    assert!(refreshed.id_token.is_some());
    assert!(refreshed.refresh_token.is_some());
    let rotated_oid = Uuid::from_slice(
        &STANDARD
            .decode(refreshed.refresh_token.as_ref().unwrap())
            .unwrap(),
    )
    .unwrap();
    let rotated = repo
        .find_by_oid(identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(rotated_oid))
        .await
        .unwrap();
    let rotated = rotated.unwrap();
    assert_eq!(rotated.type_, ClientAuthorizationType::RefreshToken);
    let rotated_data = refresh_token_data(rotated);
    assert_eq!(
        rotated_data.rotated_from,
        Some(identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(initial_refresh_oid))
    );

    let access_payload = refreshed.access_token.split('.').nth(1).unwrap();
    let access_payload: Value =
        from_slice(&URL_SAFE_NO_PAD.decode(access_payload).unwrap()).unwrap();
    let access_oid = identity_domain::openid_connect::identifier::parse_access_token_id(
        access_payload["jti"].as_str().unwrap(),
    )
    .unwrap();
    let access = repo
        .find_by_oid(
            identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(access_oid.as_uuid()),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(access.revoked_at.is_none());

    let error = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: initial_refresh_token,
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), 24015);

    for name in ["token.refresh.result", "refresh_token.rotated"] {
        sink.assert_attribute(
            name,
            "success",
            "refresh_token_oid",
            EventValue::Text(initial_refresh_oid.to_string()),
        );
        sink.assert_attribute(
            name,
            "success",
            "rotated_refresh_token_oid",
            EventValue::Text(rotated_oid.to_string()),
        );
    }
    sink.assert_attribute(
        "token.refresh.result",
        "success",
        "access_token_oid",
        EventValue::Text(access_oid.as_uuid().to_string()),
    );
    sink.assert_attribute(
        "token.refresh.result",
        "rejected",
        "refresh_token_oid",
        EventValue::Text(initial_refresh_oid.to_string()),
    );
    sink.assert_attribute(
        "refresh_token.reuse_detected",
        "detected",
        "refresh_token_oid",
        EventValue::Text(initial_refresh_oid.to_string()),
    );
    let initial_access = decode_unverified_payload(&initial.access_token);
    sink.assert_attribute(
        "token.issuance.result",
        "success",
        "access_token_oid",
        EventValue::Text(
            identity_domain::openid_connect::identifier::parse_access_token_id(
                initial_access["jti"].as_str().unwrap(),
            )
            .unwrap()
            .as_uuid()
            .to_string(),
        ),
    );
    sink.assert_attribute(
        "token.issuance.result",
        "success",
        "refresh_token_oid",
        EventValue::Text(initial_refresh_oid.to_string()),
    );
    assert!(
        repo.find_by_oid(
            identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(rotated_oid,)
        )
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some()
    );
    assert!(
        repo.find_by_oid(
            identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(access_oid.as_uuid(),)
        )
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some()
    );
}

#[tokio::test]
async fn exchange_refresh_token_accepts_protected_refresh_token_with_es256_signing_key() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let key = key_data_for_algorithm("ES256");
    let signing_key = KeyWithMaterial {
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
            public_key: key.public_key.clone(),
            private_key: key.private_key.clone(),
            certificate: Some("ES256".to_owned()),
        }),
    };
    let binding = key_jwk_binding(
        &signing_key,
        &key_data_algorithm(&signing_key),
        Uuid::new_v4(),
    );
    let service = TokenService::new(TokenServiceDependencies {
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        grant_artifact_repo: repo.clone(),
        key_repo: Arc::new(key_repo_with_keys_and_bindings(
            vec![signing_key],
            vec![binding],
        )),
        user_repo: Arc::new(InMemoryUserRepository {
            user: User {
                oid: UserOid::from_uuid(user_oid),
                version: Uuid::new_v4(),
                email: "es256-refresh@example.com".to_string(),
                email_normalized: "es256-refresh@example.com".to_string(),
                name: "ES256 Refresh".to_string(),
                name_normalized: "es256 refresh".to_string(),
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
        client_repo: Arc::new(InMemoryClientRepository),
        credential_repo: Arc::new(cred_repo_with(vec![ClientCredentialRecord {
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
        }])),
        provider_service: provider_service(),
        signing_algorithm_detector: signing_algorithm_detector(),
        data_protector: InMemoryDataProtector::new(),
    });

    let refresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access profile".to_string(),
                nonce: Some("nonce-refresh-es256".to_string()),
                code_challenge: Some(s256_challenge("verifier-refresh-es256")),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: None,
                redirect_uri: "https://client.example.com/callback".to_string(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let initial = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_string()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-refresh-es256".to_string()),
        })
        .await
        .unwrap();

    let refreshed = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: initial.refresh_token.unwrap(),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await;

    assert!(refreshed.is_ok());
}

#[tokio::test]
async fn refresh_token_preserves_auth_time_from_original_authentication() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let rsa = Rsa::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
    let public_key = rsa.public_key_to_pem().unwrap();
    let public_key_string = String::from_utf8(public_key.clone()).unwrap();
    let signing_key = KeyWithMaterial {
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
            public_key: public_key_string,
            private_key,
            certificate: None,
        }),
    };
    let binding = key_jwk_binding(
        &signing_key,
        &key_data_algorithm(&signing_key),
        Uuid::new_v4(),
    );
    let service = TokenService::new(TokenServiceDependencies {
        session_repo: sessions_of(identity_domain::user::UserOid::from_uuid(user_oid)),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        grant_artifact_repo: repo.clone(),
        key_repo: Arc::new(key_repo_with_keys_and_bindings(
            vec![signing_key],
            vec![binding],
        )),
        user_repo: Arc::new(InMemoryUserRepository {
            user: User {
                oid: UserOid::from_uuid(user_oid),
                version: Uuid::new_v4(),
                email: "auth-time@example.com".to_string(),
                email_normalized: "auth-time@example.com".to_string(),
                name: "Auth Time".to_string(),
                name_normalized: "auth time".to_string(),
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
        client_repo: Arc::new(AssignedScopesClientRepository {
            scopes: vec![
                "openid".to_string(),
                "profile".to_string(),
                "offline_access".to_string(),
                "password.change".to_string(),
            ],
        }),
        credential_repo: Arc::new(cred_repo_with(vec![ClientCredentialRecord {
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
        }])),
        provider_service: provider_service(),
        signing_algorithm_detector: signing_algorithm_detector(),
        data_protector: InMemoryDataProtector::new(),
    });
    let original_auth_time: i64 = 1713500000;

    let refresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access profile password.change".to_string(),
                nonce: Some("nonce-auth-time".to_string()),
                code_challenge: Some(s256_challenge("verifier-auth-time")),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: Some(original_auth_time),
                redirect_uri: "https://client.example.com/callback".to_string(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let initial = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_string()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-auth-time".to_string()),
        })
        .await
        .unwrap();

    let initial_refresh_token = initial.refresh_token.unwrap();
    let initial_refresh_oid =
        Uuid::from_slice(&STANDARD.decode(&initial_refresh_token).unwrap()).unwrap();
    let initial_stored = repo
        .find_by_oid(
            identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(initial_refresh_oid),
        )
        .await
        .unwrap()
        .unwrap();
    let initial_data = refresh_token_data(initial_stored);
    assert_eq!(initial_data.auth_time, Some(original_auth_time));
    assert!(
        ScopeSet::parse(&initial_data.scope)
            .unwrap()
            .allows(ApiScope::PasswordChange)
    );

    let refreshed = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: initial_refresh_token,
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap();

    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (access_payload, _) =
        jwt::decode_with_verifier(&refreshed.access_token, &verifier).unwrap();
    assert!(
        ScopeSet::parse(&refreshed.scope)
            .unwrap()
            .allows(ApiScope::PasswordChange)
    );
    assert_eq!(
        access_payload.claim(JwtClaimNames::AUTH_TIME),
        Some(&json!(original_auth_time))
    );
    let (id_payload, _) =
        jwt::decode_with_verifier(refreshed.id_token.as_ref().unwrap(), &verifier).unwrap();
    assert_eq!(
        id_payload.claim(JwtClaimNames::AUTH_TIME).unwrap(),
        &json!(original_auth_time)
    );
    assert_eq!(
        id_payload.claim(JwtClaimNames::AT_HASH).unwrap(),
        &json!(expected_at_hash(&refreshed.access_token))
    );
    assert_eq!(
        id_payload.claim(JwtClaimNames::SID),
        access_payload.claim(JwtClaimNames::SID)
    );

    let refreshed_token = refreshed.refresh_token.unwrap();
    let refreshed_oid = Uuid::from_slice(&STANDARD.decode(&refreshed_token).unwrap()).unwrap();
    let refreshed_stored = repo
        .find_by_oid(identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(refreshed_oid))
        .await
        .unwrap()
        .unwrap();
    let refreshed_data = refresh_token_data(refreshed_stored);
    assert!(
        ScopeSet::parse(&refreshed_data.scope)
            .unwrap()
            .allows(ApiScope::PasswordChange)
    );
    assert_eq!(
        refreshed_data.auth_time,
        Some(original_auth_time),
        "auth_time should be preserved across refresh"
    );
}

#[tokio::test]
async fn refresh_token_stores_none_auth_time_when_code_has_none() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let service = build_token_service(repo.clone(), user_oid);

    let refresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access".to_string(),
                nonce: None,
                code_challenge: Some(s256_challenge("verifier-no-auth-time")),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: None,
                redirect_uri: "https://client.example.com/callback".to_string(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let initial = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_string()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_string()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-no-auth-time".to_string()),
        })
        .await
        .unwrap();

    let refresh_token = initial.refresh_token.unwrap();
    let refresh_oid = Uuid::from_slice(&STANDARD.decode(&refresh_token).unwrap()).unwrap();
    let stored = repo
        .find_by_oid(identity_domain::oauth_grant::ClientAuthorizationOid::from_uuid(refresh_oid))
        .await
        .unwrap()
        .unwrap();
    let data = refresh_token_data(stored);
    assert_eq!(data.auth_time, None);
}

#[tokio::test]
async fn refresh_token_accepts_expired_temporary_lock_and_rejects_active_or_permanent_lock() {
    let now = Timestamp::now();
    for (locked_until, should_succeed) in [
        (Some(now - SignedDuration::from_secs(5)), true),
        (Some(now + SignedDuration::from_mins(10)), false),
        (None, false),
    ] {
        let repo = Arc::new(mock_grant_artifact_repo());
        let user_oid = Uuid::new_v4();
        let mut user = crate::openid_connect::token::tests::test_user(user_oid);
        user.locked = true;
        user.locked_until = locked_until;
        let service = build_token_service_with_user(repo.clone(), user);
        let refresh_record = repo
            .create(
                ClientOid::from_uuid(Uuid::nil()),
                ClientAuthorizationData::RefreshToken(RefreshTokenData {
                    resources: Vec::new(),
                    scope: "openid offline_access".to_owned(),
                    user_oid: UserOid::from_uuid(user_oid),
                    session_oid: Some(SessionOid::generate()),
                    protected_session_id: None,
                    auth_time: None,
                    acr: None,
                    amr: vec![],
                    acr_values: Vec::new(),
                    rotated_from: None,
                    authorization_code_oid: None,
                    device_authorization_oid: None,
                    client_authentication_mode: None,
                }),
                now + SignedDuration::from_mins(10),
            )
            .await
            .unwrap();
        let outcome = service
            .exchange_refresh_token(RefreshTokenGrantParams {
                resources: Vec::new(),
                scope: None,
                refresh_token: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
                client_id: Some(identity_domain::openid_connect::identifier::client_id(
                    Uuid::nil(),
                )),
                client_secret: Some("secret-123".to_owned()),
                client_secret_basic: true,
                client_assertion_type: None,
                client_assertion: None,
            })
            .await;
        if should_succeed {
            assert!(
                outcome.is_ok(),
                "expired temporary lockout should allow token refresh"
            );
        } else {
            use crate::error::code::AppErrorCode;
            assert_eq!(
                outcome.unwrap_err().code(),
                crate::error::codes::token::TokenErrorCode::RefreshTokenUserNotFound.code()
            );
        }
    }
}

#[tokio::test]
async fn unreadable_key_material_is_not_an_invalid_refresh_token() {
    let mut service = build_token_service(Arc::new(mock_grant_artifact_repo()), Uuid::new_v4());
    service.data_protector = Arc::new(UnreadableKeyProtector);

    let error = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: STANDARD.encode(Uuid::new_v4().as_bytes()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_owned()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::Internal);
}

fn refresh_params(refresh_token: &str) -> RefreshTokenGrantParams {
    RefreshTokenGrantParams {
        resources: Vec::new(),
        scope: None,
        refresh_token: refresh_token.to_owned(),
        client_id: Some(identity_domain::openid_connect::identifier::client_id(
            Uuid::nil(),
        )),
        client_secret: Some("secret-123".to_owned()),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
    }
}

async fn stored_refresh_token(repo: &MockGrantArtifactRepository, user_oid: Uuid) -> String {
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                scope: "openid offline_access".to_owned(),
                resources: Vec::new(),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: Some(identity_domain::authentication::SessionOid::generate()),
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                rotated_from: None,
                authorization_code_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
            }),
            Timestamp::now() + SignedDuration::from_hours(24),
        )
        .await
        .unwrap();
    STANDARD.encode(record.oid.as_uuid().as_bytes())
}

#[tokio::test]
async fn repeated_reuse_is_rejected_but_reported_once() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let sink = Arc::new(RecordingSink::default());
    let service = build_token_service(repo.clone(), user_oid).with_events(sink.clone());
    let token = stored_refresh_token(&repo, user_oid).await;

    service
        .exchange_refresh_token(refresh_params(&token))
        .await
        .unwrap();
    for _ in 0..3 {
        let error = service
            .exchange_refresh_token(refresh_params(&token))
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            crate::error::codes::token::TokenErrorCode::RefreshTokenInvalid.code()
        );
    }
    let reports = sink
        .names()
        .into_iter()
        .filter(|name| *name == "refresh_token.reuse_detected")
        .count();
    assert_eq!(reports, 1);
}

/// Reads protected tokens but cannot issue new ones.
struct UnprotectOnly;

#[async_trait::async_trait]
impl DataProtector for UnprotectOnly {
    async fn protect(
        &self,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        UnreadableKeyProtector.protect(purpose, plaintext).await
    }

    async fn unprotect(&self, purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError> {
        InMemoryDataProtector.unprotect(purpose, token).await
    }
}

#[tokio::test]
async fn a_token_that_could_not_be_issued_leaves_the_presented_one_usable() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let mut service = build_token_service(repo.clone(), user_oid);
    let token = stored_refresh_token(&repo, user_oid).await;

    let working = std::mem::replace(&mut service.data_protector, Arc::new(UnprotectOnly));
    let error = service
        .exchange_refresh_token(refresh_params(&token))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);

    service.data_protector = working;
    service
        .exchange_refresh_token(refresh_params(&token))
        .await
        .unwrap();
}
