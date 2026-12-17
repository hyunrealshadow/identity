//! Restarting a sign-in that ran out of time, and where to go when it cannot.

use identity_domain::authentication::LoginStatus;
use jiff::SignedDuration;

use crate::{
    error::{
        code::AppErrorCode,
        codes::{auth::AuthErrorCode, authorize::AuthorizeErrorCode},
    },
    openid_connect::{
        authorize::tests::fixtures::repositories::{
            ClientAuthorizationState, insert_legacy_authorization_request_for_test,
            mock_grant_artifact_repo_with_state, mock_user_consent_repo_with_state,
        },
        remote::test_remote_fetcher,
        tests::fixtures::{
            client::{test_client, test_metadata, test_platforms, test_scopes},
            rbac::TestAuthorityQueryRepository,
            sessions::own_sessions,
        },
    },
};

use super::{fixtures::*, *};

/// A sign-in in `status` whose own deadline and whose authorization request's
/// deadline lie `login` and `request` from now.
async fn sign_in(
    status: LoginStatus,
    login: SignedDuration,
    request: SignedDuration,
) -> (AuthorizeService, String) {
    let state = Arc::new(ClientAuthorizationState::default());
    let logins = mock_login_repo();
    let mut pending = logins.create_pending_login.lock().unwrap().clone().unwrap();
    let (authorization, _) = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    )
    .validate_request(params("openid"))
    .await
    .unwrap();
    let request_oid = insert_legacy_authorization_request_for_test(&state, &authorization);
    state
        .records
        .lock()
        .unwrap()
        .get_mut(&request_oid)
        .unwrap()
        .expires_at = Timestamp::now() + request;
    pending.status = status;
    pending.expires_at = Timestamp::now() + login;
    pending.client_authorization_oid = request_oid;
    let login_oid = pending.oid;
    *logins.find_by_oid_result.lock().unwrap() = Some(Some(pending));

    let service = AuthorizeService::new(AuthorizeServiceDependencies {
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        session_repo: own_sessions(),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(empty_cred_repo()),
        grant_artifact_repo: Arc::new(mock_grant_artifact_repo_with_state(state.clone())),
        user_consent_repo: Arc::new(mock_user_consent_repo_with_state(state)),
        login_repo: Arc::new(logins),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    });
    let login_id = service.encrypt_login_id(login_oid).await.unwrap();
    (service, login_id)
}

const PAST: SignedDuration = SignedDuration::from_mins(-1);
const FUTURE: SignedDuration = SignedDuration::from_mins(5);

#[tokio::test]
async fn a_sign_in_past_its_deadline_restarts_before_anything_marked_it_expired() {
    let (service, login_id) = sign_in(LoginStatus::IDENTIFIER_VERIFIED, PAST, FUTURE).await;

    service.restart_login_flow(&login_id).await.unwrap();
}

#[tokio::test]
async fn a_sign_in_that_can_still_continue_does_not_restart() {
    let (service, login_id) = sign_in(LoginStatus::IDENTIFIER_VERIFIED, FUTURE, FUTURE).await;

    let error = service.restart_login_flow(&login_id).await.unwrap_err();

    assert_eq!(error.code(), AuthErrorCode::InvalidLoginState.code());
}

#[tokio::test]
async fn a_finished_sign_in_does_not_restart_after_its_deadline() {
    let (service, login_id) = sign_in(LoginStatus::AUTHENTICATED, PAST, FUTURE).await;

    let error = service.restart_login_flow(&login_id).await.unwrap_err();

    assert_eq!(error.code(), AuthErrorCode::InvalidLoginState.code());
}

#[tokio::test]
async fn nothing_restarts_once_the_authorization_request_expired() {
    let (service, login_id) = sign_in(LoginStatus::EXPIRED, PAST, PAST).await;

    let error = service.restart_login_flow(&login_id).await.unwrap_err();

    assert_eq!(
        error.code(),
        AuthorizeErrorCode::InteractionUnavailable.code()
    );
}

#[test]
fn starting_over_prefers_the_login_entry_then_the_home_page() {
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let sign_in_again = |initiate: Option<&str>, home: Option<&str>| {
        let mut metadata = test_metadata(None, None);
        metadata.initiate_login_uri = initiate.map(|uri| uri.parse().unwrap());
        metadata.client_uri = home.map(|uri| uri.parse().unwrap());
        let client = OpenIdConnectClient::new(
            test_client(ClientOid::from_uuid(TEST_CLIENT_ID)),
            metadata,
            test_platforms(),
            test_scopes(),
        )
        .unwrap();
        service.sign_in_again_uri(&client).unwrap()
    };
    let home = "https://rp.example.com/";

    let entry = sign_in_again(Some("https://rp.example.com/login"), Some(home)).unwrap();
    assert_eq!(entry.path(), "/login");
    assert!(
        entry
            .query_pairs()
            .any(|(key, value)| key == "iss" && value == "https://identity.example.com/")
    );
    assert_eq!(sign_in_again(None, Some(home)).unwrap().as_str(), home);
    assert!(sign_in_again(None, None).is_none());
}
