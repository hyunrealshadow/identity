use identity_domain::{authentication::SessionOid, openid_connect::GrantType};
use jiff::SignedDuration;

use crate::openid_connect::token::tests::fixtures::*;
use crate::openid_connect::token::tests::*;

fn refresh_token_data(user_oid: Uuid) -> RefreshTokenData {
    RefreshTokenData {
        resources: Vec::new(),
        scope: "openid offline_access".to_string(),
        user_oid: UserOid::from_uuid(user_oid),
        session_oid: Some(SessionOid::generate()),
        protected_session_id: None,
        auth_time: None,
        acr: None,
        amr: vec!["pwd".to_owned()],
        acr_values: Vec::new(),
        rotated_from: None,
        authorization_code_oid: None,
        device_authorization_oid: None,
        client_authentication_mode: None,
    }
}

#[tokio::test]
async fn code_exchange_rejects_client_without_authorization_code_grant() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let service = build_token_service_with_client_repo(
        repo.clone(),
        user_oid,
        Arc::new(RestrictedGrantClientRepository {
            grant_types: vec![GrantType::RefreshToken],
        }),
    );

    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access".to_string(),
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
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

    let error = service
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
            code_verifier: None,
        })
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24061);
    let stored = repo.find_by_oid(record.oid).await.unwrap().unwrap();
    assert!(
        stored.revoked_at.is_none(),
        "a rejected grant must not consume the authorization code"
    );
}

#[tokio::test]
async fn code_exchange_does_not_issue_unusable_refresh_token() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let service = build_token_service_with_client_repo(
        repo.clone(),
        user_oid,
        Arc::new(RestrictedGrantClientRepository {
            grant_types: vec![GrantType::AuthorizationCode],
        }),
    );
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid offline_access".to_owned(),
                nonce: None,
                code_challenge: None,
                code_challenge_method: None,
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: None,
                amr: vec!["pwd".to_owned()],
                acr_values: Vec::new(),
                auth_time: None,
                redirect_uri: "https://client.example.com/callback".to_owned(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();

    let response = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: STANDARD.encode(record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".to_owned()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".to_owned()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: None,
        })
        .await
        .unwrap();
    assert!(response.refresh_token.is_none());
}

#[tokio::test]
async fn refresh_exchange_rejects_client_without_refresh_token_grant() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let service = build_token_service_with_client_repo(
        repo.clone(),
        user_oid,
        Arc::new(RestrictedGrantClientRepository {
            grant_types: vec![GrantType::AuthorizationCode],
        }),
    );

    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(refresh_token_data(user_oid)),
            Timestamp::now() + SignedDuration::from_hours(24),
        )
        .await
        .unwrap();

    let error = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: STANDARD.encode(record.oid.as_uuid().as_bytes()),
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

    assert_eq!(error.code(), 24061);
    let stored = repo.find_by_oid(record.oid).await.unwrap().unwrap();
    assert!(
        stored.revoked_at.is_none(),
        "a rejected grant must not consume the refresh token"
    );
}

#[tokio::test]
async fn grant_permission_is_checked_before_the_refresh_token_lookup() {
    // The device-only client holds no refresh grant; an unknown refresh token
    // must report the grant violation rather than invalid_grant, which keeps
    // the check independent from stored token state.
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let service = build_token_service_with_client_repo(
        repo.clone(),
        user_oid,
        Arc::new(RestrictedGrantClientRepository {
            grant_types: vec![GrantType::DeviceCode],
        }),
    );

    let error = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: Vec::new(),
            scope: None,
            refresh_token: STANDARD.encode(Uuid::new_v4().as_bytes()),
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

    assert_eq!(
        error.code(),
        24061,
        "grant permission is checked before the token is looked up"
    );
}
