use identity_domain::{
    oauth_grant::{
        AccessTokenData, AccessTokenOid, AccessTokenPrincipal, ClientAuthenticationMode,
    },
    user::UserOid,
};
use jiff::SignedDuration;

use crate::{
    error::{code::AppErrorCode, codes::token::TokenErrorCode, kind::ErrorKind},
    openid_connect::{signing::AccessTokenJwtInput, token::TokenRevocationParams},
};

use super::*;

fn request(token: String) -> TokenRevocationParams {
    TokenRevocationParams {
        token,
        client_id: Some(identity_domain::protocol::identifier::client_id(Uuid::nil())),
        client_secret: Some("secret-123".to_owned()),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
    }
}

#[tokio::test]
async fn unknown_token_succeeds_after_client_authentication() {
    let service = fixtures::build_token_service(
        Arc::new(fixtures::mock_grant_artifact_repo()),
        Uuid::new_v4(),
    );
    service
        .revoke_token(request("unknown-token".to_owned()))
        .await
        .unwrap();
}

#[tokio::test]
async fn refresh_token_revokes_its_grant() {
    let mut repo = fixtures::mock_grant_artifact_repo();
    repo.expect_revoke_refresh_grant_for_client()
        .times(1)
        .returning(|_, _, _| Ok(()));
    let repo = Arc::new(repo);
    let service = fixtures::build_token_service(repo.clone(), Uuid::new_v4());
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                resources: Vec::new(),
                scope: "openid offline_access".to_owned(),
                user_oid: UserOid::generate(),
                session_oid: None,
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
            Timestamp::now() + SignedDuration::from_hours(1),
        )
        .await
        .unwrap();
    let token = STANDARD.encode(record.oid.as_uuid().as_bytes());
    service.revoke_token(request(token)).await.unwrap();
}

#[tokio::test]
async fn public_flow_disabled_blocks_revocation_of_previously_public_token() {
    let mut repo = fixtures::mock_grant_artifact_repo();
    repo.expect_revoke_refresh_grant_for_client().times(0);
    let repo = Arc::new(repo);
    let service = fixtures::build_token_service(repo.clone(), Uuid::new_v4());
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                resources: Vec::new(),
                scope: "offline_access".to_owned(),
                user_oid: UserOid::generate(),
                session_oid: None,
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: vec![],
                acr_values: Vec::new(),
                rotated_from: None,
                authorization_code_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: Some(ClientAuthenticationMode::Public),
            }),
            Timestamp::now() + SignedDuration::from_hours(1),
        )
        .await
        .unwrap();
    let mut request = request(STANDARD.encode(record.oid.as_uuid().as_bytes()));
    request.client_secret = None;
    assert_eq!(
        service.revoke_token(request).await.unwrap_err().code(),
        24031
    );
}

#[tokio::test]
async fn disabled_public_method_cannot_revoke_a_confidential_token_without_credentials() {
    let repo = Arc::new(fixtures::mock_grant_artifact_repo());
    let service = fixtures::build_token_service(repo.clone(), Uuid::new_v4());
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                resources: Vec::new(),
                scope: "offline_access".to_owned(),
                user_oid: UserOid::generate(),
                session_oid: None,
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: vec![],
                acr_values: Vec::new(),
                rotated_from: None,
                authorization_code_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: Some(ClientAuthenticationMode::Confidential),
            }),
            Timestamp::now() + SignedDuration::from_hours(1),
        )
        .await
        .unwrap();
    let mut request = request(STANDARD.encode(record.oid.as_uuid().as_bytes()));
    request.client_secret = None;
    let error = service.revoke_token(request).await.unwrap_err();
    assert_eq!(error.code(), TokenErrorCode::ClientAuthRequired.code());
}

#[tokio::test]
async fn another_clients_refresh_token_is_rejected() {
    let repo = Arc::new(fixtures::mock_grant_artifact_repo());
    let service = fixtures::build_token_service(repo.clone(), Uuid::new_v4());
    let record = repo
        .create(
            ClientOid::generate(),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                resources: Vec::new(),
                scope: "offline_access".to_owned(),
                user_oid: UserOid::generate(),
                session_oid: None,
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
            Timestamp::now() + SignedDuration::from_hours(1),
        )
        .await
        .unwrap();
    let error = service
        .revoke_token(request(STANDARD.encode(record.oid.as_uuid().as_bytes())))
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        TokenErrorCode::RefreshTokenClientMismatch.code()
    );
}

#[tokio::test]
async fn signed_access_token_revokes_only_its_record() {
    let mut repo = fixtures::mock_grant_artifact_repo();
    repo.expect_revoke_access_token_for_client()
        .times(1)
        .returning(|_, _, _| Ok(()));
    let repo = Arc::new(repo);
    let user_oid = Uuid::new_v4();
    let service = fixtures::build_token_service(repo.clone(), user_oid);
    let record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: "openid".to_owned(),
                resources: Vec::new(),
                user_oid: Some(UserOid::from_uuid(user_oid)),
                principal: AccessTokenPrincipal::User,
                session_oid: None,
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
            Timestamp::now() + SignedDuration::from_hours(1),
        )
        .await
        .unwrap();
    let issuer = service.provider_service.issuer().unwrap();
    let (key_id, private_key_pem, alg) = service.load_signing_key().await.unwrap();
    let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());
    let client = service
        .client_repo
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let subject = identity_domain::protocol::identifier::user_subject(user_oid);
    let token = service
        .issue_access_token(AccessTokenJwtInput {
            resources: &[],
            token_oid: AccessTokenOid::from_uuid(record.oid.as_uuid()),
            key_id: &key_id,
            private_key_pem: &private_key_pem,
            alg,
            issuer: &issuer,
            audience: &client_id,
            client_id: &client_id,
            subject: &subject,
            principal: AccessTokenPrincipal::User,
            client: &client,
            user: None,
            protected_session_id: None,
            scope: "openid",
            auth_time: None,
            acr: None,
            amr: &[],
        })
        .await
        .unwrap();
    service
        .revoke_token(request(format!("{token}x")))
        .await
        .unwrap();
    service.revoke_token(request(token)).await.unwrap();
}

#[tokio::test]
async fn unreadable_key_material_fails_the_revocation() {
    let mut service = fixtures::build_token_service(
        Arc::new(fixtures::mock_grant_artifact_repo()),
        Uuid::new_v4(),
    );
    service.data_protector = Arc::new(fixtures::UnreadableKeyProtector);

    let error = service
        .revoke_token(request(STANDARD.encode(Uuid::new_v4().as_bytes())))
        .await
        .unwrap_err();

    assert_eq!(error.kind(), ErrorKind::Internal);
}
