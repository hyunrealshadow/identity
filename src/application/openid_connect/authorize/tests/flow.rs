use crate::openid_connect::authorize::AuthorizationApproval;
use crate::openid_connect::tests::fixtures::{
    rbac::{TestManagementAuthorityRepository, TestRbacRepository},
    scope_catalog::TestScopeCatalog,
    sessions::own_sessions,
};
use std::{collections::HashMap, str};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_domain::{
    authentication::{AuthenticationContextClass, LoginStatus, model::Login},
    key::material::AsymmetricKeyData,
    oauth_grant::{ConsentState, SelectionSource},
    openid_connect::{
        API_RESOURCE, PromptValue, ScopeSet, SubjectType, model::claim::JwtClaimNames,
    },
};
use jiff::SignedDuration;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::form_urlencoded::parse;

use crate::openid_connect::{
    authorize::tests::fixtures::repositories::{
        ClientAuthorizationState, completed_at_for_test,
        insert_legacy_authorization_request_for_test, mock_grant_artifact_repo_with_state,
        mock_user_consent_repo_with_state, set_stored_request_redirect_uri_for_test,
    },
    remote::test_remote_fetcher,
    tests::fixtures::{
        client::{test_client, test_metadata, test_platforms, test_scopes},
        mocks::{MockKeyRepository, user_repo_with},
    },
};

use super::fixtures::*;
use super::*;

type AuthorizeServiceWithRequestRepo = (AuthorizeService, Arc<ClientAuthorizationState>);

fn implicit_client() -> OpenIdConnectClient {
    OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(Uuid::nil())),
        test_metadata(None, None),
        test_platforms(),
        test_scopes(),
    )
    .unwrap()
}

fn pairwise_implicit_client() -> OpenIdConnectClient {
    let mut metadata = test_metadata(None, None);
    metadata.subject_type = Some(SubjectType::Pairwise);
    metadata.sector_identifier_uri = Some("https://sector.example.com/redirects".parse().unwrap());
    OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(Uuid::nil())),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap()
}

fn hybrid_user(user_oid: Uuid) -> User {
    User {
        oid: UserOid::from_uuid(user_oid),
        version: Uuid::new_v4(),
        email: "hybrid@example.com".to_string(),
        email_normalized: "hybrid@example.com".to_string(),
        name: "Hybrid User".to_string(),
        name_normalized: "hybrid user".to_string(),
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

fn id_token_user(user_oid: Uuid) -> User {
    User {
        oid: UserOid::from_uuid(user_oid),
        version: Uuid::new_v4(),
        email: "alice@example.com".to_string(),
        email_normalized: "alice@example.com".to_string(),
        name: "Alice Example".to_string(),
        name_normalized: "alice example".to_string(),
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

fn expected_hash_for_rs256(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..16])
}

fn hybrid_binding(key_oid: KeyOid, binding_oid: Uuid) -> KeyJwk {
    KeyJwk {
        oid: KeyJwkOid::from_uuid(binding_oid),
        key_oid,
        algorithm: "RS256".parse().unwrap(),
        jwk: PublicJwk::Rsa {
            key_use: Some("sig".to_owned()),
            alg: Some("RS256".to_owned()),
            kid: Some(binding_oid.to_string()),
            n: "modulus".to_owned(),
            e: "AQAB".to_owned(),
            x5c: None,
            x5t: None,
            x5t_s256: None,
        },
        created_at: Timestamp::now(),
    }
}

fn default_authorize_service_with_request_repo() -> AuthorizeServiceWithRequestRepo {
    let state = Arc::new(ClientAuthorizationState::default());
    let grant_artifact_repo = Arc::new(mock_grant_artifact_repo_with_state(state.clone()));
    let user_consent_repo = Arc::new(mock_user_consent_repo_with_state(state.clone()));
    let service = AuthorizeService::new(AuthorizeServiceDependencies {
        scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
        session_repo: own_sessions(),
        management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
        rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
        client_repo: Arc::new(FoundClientRepository),
        credential_repo: Arc::new(empty_cred_repo()),
        grant_artifact_repo,
        user_consent_repo,
        login_repo: Arc::new(mock_login_repo()),
        user_repo: Arc::new(stub_user_repo()),
        key_repo: Arc::new(stub_key_repo()),
        provider_service: provider_service(),
        signing_algorithm_detector: test_signing_algorithm_detector(),
        data_protector: test_data_protector(),
        remote_fetcher: test_remote_fetcher(),
    });

    (service, state)
}

fn hybrid_key_repo(private_key: &[u8], key_oid: KeyOid, binding_oid: Uuid) -> MockKeyRepository {
    let key = KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: key_oid,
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
            public_key: String::new(),
            private_key: str::from_utf8(private_key).unwrap().to_string(),
            certificate: None,
        }),
    };
    let binding = hybrid_binding(key_oid, binding_oid);

    let mut key_repo = MockKeyRepository::new();
    let k = key;
    key_repo.expect_find_by_oid().returning(move |_| Ok(None));
    key_repo
        .expect_list_active_asymmetric()
        .returning(move || Ok(vec![k.clone()]));
    key_repo
        .expect_list_decryptable_symmetric()
        .returning(|| Ok(vec![]));

    let b = vec![binding];
    let b2 = b.clone();
    key_repo
        .expect_list_active_jwks()
        .returning(move || Ok(b.clone()));
    key_repo
        .expect_find_active_jwk_by_key_oid_and_algorithm()
        .returning(move |oid, alg| {
            Ok(b2
                .iter()
                .find(|b| b.key_oid == oid && b.algorithm.as_str() == alg.as_str())
                .cloned())
        });

    key_repo
}

/// Approval by the session that [`own_sessions`] knows for `user_oid`.
fn approval(user_oid: Uuid) -> AuthorizationApproval {
    AuthorizationApproval {
        session_oid: SessionOid::from_uuid(user_oid),
        user_oid,
        op_browser_state: None,
        auth_time: None,
        existing_session: false,
    }
}

#[tokio::test]
async fn create_authorization_request_returns_oid() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    assert_ne!(oid.as_uuid(), Uuid::nil());
}

#[tokio::test]
async fn create_login_flow_returns_protected_id() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_request_id = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let login_id = service
        .create_login_flow(request.client_id.as_uuid(), authorization_request_id, &[])
        .await
        .unwrap();

    assert!(!login_id.is_empty());
}

#[tokio::test]
async fn restart_login_flow_creates_fresh_login_for_same_authorization() {
    let login_repo = Arc::new(mock_login_repo());
    let new_login_oid = login_repo
        .create_pending_login
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .oid;
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        login_repo.clone(),
    );
    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let old_login_oid = identity_domain::authentication::LoginOid::generate();
    *login_repo.find_by_oid_result.lock().unwrap() = Some(Some(Login {
        oid: old_login_oid,
        client_oid: request.client_id.as_uuid(),
        client_authorization_oid: authorization_oid,
        session_oid: None,
        user_oid: Some(identity_domain::user::UserOid::generate()),
        status: LoginStatus::EXPIRED,
        failed_attempts: 0,
        created_at: Timestamp::now() - SignedDuration::from_mins(6),
        expires_at: Timestamp::now() - SignedDuration::from_mins(1),
        acr: None,
        submitted_identifier: None,
        requested_acr_values: vec![AuthenticationContextClass::MultiFactor],
        amr: Vec::new(),
    }));
    let old_login_id = service.encrypt_login_id(old_login_oid).await.unwrap();

    let restarted_id = service.restart_login_flow(&old_login_id).await.unwrap();

    assert_eq!(
        service.decrypt_login_id(&restarted_id).await.unwrap(),
        new_login_oid
    );
    assert!(login_repo.bind_session_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn switch_login_account_resets_the_same_login_for_same_authorization() {
    let login_repo = Arc::new(mock_login_repo());
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        login_repo.clone(),
    );
    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let old_login_oid = identity_domain::authentication::LoginOid::generate();
    let original_expires_at = Timestamp::now() + SignedDuration::from_mins(5);
    *login_repo.find_by_oid_result.lock().unwrap() = Some(Some(Login {
        oid: old_login_oid,
        client_oid: request.client_id.as_uuid(),
        client_authorization_oid: authorization_oid,
        session_oid: Some(SessionOid::generate()),
        user_oid: Some(identity_domain::user::UserOid::generate()),
        status: LoginStatus::IDENTIFIER_VERIFIED,
        failed_attempts: 2,
        created_at: Timestamp::now(),
        expires_at: original_expires_at,
        acr: Some(AuthenticationContextClass::SingleFactor),
        submitted_identifier: None,
        requested_acr_values: vec![AuthenticationContextClass::MultiFactor],
        amr: Vec::new(),
    }));
    let old_login_id = service.encrypt_login_id(old_login_oid).await.unwrap();

    let switched_id = service.switch_login_account(&old_login_id).await.unwrap();

    assert_eq!(switched_id, old_login_id);
    assert_eq!(
        service.decrypt_login_id(&switched_id).await.unwrap(),
        old_login_oid
    );
    assert_eq!(
        login_repo.reset_identity_calls.lock().unwrap().as_slice(),
        &[old_login_oid]
    );
    assert!(login_repo.create_pending_calls.lock().unwrap().is_empty());
    let reset_login = login_repo
        .find_by_oid_result
        .lock()
        .unwrap()
        .clone()
        .flatten()
        .unwrap();
    assert_eq!(reset_login.status, LoginStatus::CREATED);
    assert_eq!(reset_login.expires_at, original_expires_at);
    assert_eq!(
        reset_login.requested_acr_values,
        vec![AuthenticationContextClass::MultiFactor]
    );
    assert!(reset_login.user_oid.is_none());
    assert!(reset_login.session_oid.is_none());
    assert!(reset_login.acr.is_none());
    assert_eq!(reset_login.failed_attempts, 0);
}

#[tokio::test]
async fn switch_login_account_rejects_forced_reauthentication() {
    let login_repo = Arc::new(mock_login_repo());
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        login_repo.clone(),
    );
    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let selected_session_oid = SessionOid::generate();
    let selected_user_oid = Uuid::new_v4();
    service
        .record_authorization_selection(
            authorization_oid,
            selected_session_oid,
            identity_domain::user::UserOid::from_uuid(selected_user_oid),
            Some("protected-session".to_owned()),
            SelectionSource::Reauthentication,
        )
        .await
        .unwrap();
    let login_oid = identity_domain::authentication::LoginOid::generate();
    *login_repo.find_by_oid_result.lock().unwrap() = Some(Some(Login {
        oid: login_oid,
        client_oid: request.client_id.as_uuid(),
        client_authorization_oid: authorization_oid,
        session_oid: Some(selected_session_oid),
        user_oid: Some(identity_domain::user::UserOid::from_uuid(selected_user_oid)),
        status: LoginStatus::IDENTIFIER_VERIFIED,
        failed_attempts: 0,
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_mins(5),
        acr: None,
        submitted_identifier: None,
        requested_acr_values: Vec::new(),
        amr: Vec::new(),
    }));
    let login_id = service.encrypt_login_id(login_oid).await.unwrap();

    let error = service.switch_login_account(&login_id).await.unwrap_err();

    assert_eq!(error.code(), 11005);
    assert!(login_repo.reset_identity_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn restart_login_flow_preserves_reauthentication_subject_and_session() {
    let login_repo = Arc::new(mock_login_repo());
    let new_login_oid = login_repo
        .create_pending_login
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .oid;
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        login_repo.clone(),
    );
    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let selected_session_oid = SessionOid::generate();
    let selected_user_oid = Uuid::new_v4();
    service
        .record_authorization_selection(
            authorization_oid,
            selected_session_oid,
            identity_domain::user::UserOid::from_uuid(selected_user_oid),
            Some("protected-session".to_owned()),
            SelectionSource::Reauthentication,
        )
        .await
        .unwrap();
    let old_login_oid = identity_domain::authentication::LoginOid::generate();
    *login_repo.find_by_oid_result.lock().unwrap() = Some(Some(Login {
        oid: old_login_oid,
        client_oid: request.client_id.as_uuid(),
        client_authorization_oid: authorization_oid,
        session_oid: Some(selected_session_oid),
        user_oid: Some(identity_domain::user::UserOid::from_uuid(selected_user_oid)),
        status: LoginStatus::EXPIRED,
        failed_attempts: 0,
        created_at: Timestamp::now() - SignedDuration::from_mins(6),
        expires_at: Timestamp::now() - SignedDuration::from_mins(1),
        acr: None,
        submitted_identifier: None,
        requested_acr_values: vec![AuthenticationContextClass::MultiFactor],
        amr: Vec::new(),
    }));
    let old_login_id = service.encrypt_login_id(old_login_oid).await.unwrap();

    let restarted_id = service.restart_login_flow(&old_login_id).await.unwrap();

    assert_eq!(
        service.decrypt_login_id(&restarted_id).await.unwrap(),
        new_login_oid
    );
    assert_eq!(
        login_repo.bind_session_calls.lock().unwrap().as_slice(),
        &[(new_login_oid, selected_session_oid)]
    );
}

#[tokio::test]
async fn restart_login_flow_rejects_a_login_that_is_still_in_progress() {
    let login_repo = Arc::new(mock_login_repo());
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        login_repo.clone(),
    );
    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let old_login_oid = identity_domain::authentication::LoginOid::generate();
    *login_repo.find_by_oid_result.lock().unwrap() = Some(Some(Login {
        oid: old_login_oid,
        client_oid: request.client_id.as_uuid(),
        client_authorization_oid: authorization_oid,
        session_oid: None,
        user_oid: Some(identity_domain::user::UserOid::generate()),
        status: LoginStatus::IDENTIFIER_VERIFIED.to_owned(),
        failed_attempts: 0,
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_mins(5),
        acr: None,
        submitted_identifier: None,
        requested_acr_values: Vec::new(),
        amr: Vec::new(),
    }));
    let old_login_id = service.encrypt_login_id(old_login_oid).await.unwrap();

    let error = service.restart_login_flow(&old_login_id).await.unwrap_err();

    assert_eq!(error.code(), 11005);
    assert!(login_repo.bind_session_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn load_authorization_request_returns_stored_data() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let loaded = service.load_authorization_request(oid).await.unwrap();

    assert_eq!(loaded.state, "state123");
    assert_eq!(loaded.scope, "openid profile");
}

#[tokio::test]
async fn validate_request_accepts_a_scope_without_openid() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("profile"))
        .await
        .expect("a code request without openid is a plain OAuth authorization");

    assert!(
        !request.scope.contains_openid(),
        "the request stays a plain OAuth authorization"
    );
}

#[tokio::test]
async fn client_authentication_defaults_apply_and_request_values_override_them() {
    let service = build_test_service(
        Arc::new(DefaultsClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let (request, _) = service.validate_request(params("openid")).await.unwrap();
    assert_eq!(request.max_age, Some(300));
    assert_eq!(
        request.acr_values,
        Some(vec![AuthenticationContextClass::MultiFactor])
    );

    let mut explicit = params("openid");
    explicit.max_age = Some("0".to_owned());
    explicit.acr_values = Some(AuthenticationContextClass::SingleFactor.to_string());
    let (request, _) = service.validate_request(explicit).await.unwrap();
    assert_eq!(request.max_age, Some(0));
    assert_eq!(
        request.acr_values,
        Some(vec![AuthenticationContextClass::SingleFactor])
    );
}

#[tokio::test]
async fn validate_request_requires_openid_for_an_id_token_response() {
    let (service, _) = default_authorize_service_with_request_repo();

    let mut request_params = params("profile");
    request_params.response_type = "id_token".to_string();

    let error = service.validate_request(request_params).await.unwrap_err();

    assert_eq!(
        error.code(),
        23006,
        "an ID token response is what makes the request OIDC"
    );
}

#[tokio::test]
async fn create_authorization_request_stores_wrapped_request_with_pending_interaction() {
    let (service, _) = default_authorize_service_with_request_repo();

    let mut request_params = params("openid profile");
    request_params.max_age = Some("300".to_string());

    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let stored = service
        .load_stored_authorization_request(oid)
        .await
        .unwrap();

    assert_eq!(stored.request.max_age, Some(300));
    assert_eq!(stored.interaction.consent_state, ConsentState::Pending);
    assert_eq!(stored.interaction.selection_source, None);
}

#[tokio::test]
async fn load_stored_authorization_request_supports_legacy_plain_request_rows() {
    let (service, request_repo) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = insert_legacy_authorization_request_for_test(&request_repo, &request);
    let stored = service
        .load_stored_authorization_request(oid)
        .await
        .unwrap();

    assert_eq!(stored.request.state, "state123");
    assert_eq!(stored.interaction.consent_state, ConsentState::Pending);
    assert_eq!(stored.interaction.selection_source, None);
}

#[tokio::test]
async fn record_selected_session_upgrades_auto_to_fresh_login() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    service
        .record_authorization_selection(
            authorization_oid,
            SessionOid::generate(),
            identity_domain::user::UserOid::generate(),
            None,
            SelectionSource::Auto,
        )
        .await
        .unwrap();

    let fresh_session = SessionOid::generate();
    let fresh_user = identity_domain::user::UserOid::generate();
    service
        .record_authorization_selection(
            authorization_oid,
            fresh_session,
            fresh_user,
            None,
            SelectionSource::FreshLogin,
        )
        .await
        .unwrap();

    let stored = service
        .load_stored_authorization_request(authorization_oid)
        .await
        .unwrap();

    assert_eq!(stored.interaction.selected_session_oid, Some(fresh_session));
    assert_eq!(stored.interaction.selected_user_oid, Some(fresh_user));
    assert_eq!(
        stored.interaction.selection_source,
        Some(SelectionSource::FreshLogin)
    );
}

#[tokio::test]
async fn record_consent_decision_is_single_write_while_pending() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    service
        .record_consent_decision(authorization_oid, ConsentState::Approved)
        .await
        .unwrap();

    let error = service
        .record_consent_decision(authorization_oid, ConsentState::Denied)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23062);
}

#[tokio::test]
async fn mark_authorization_request_completed_allows_only_the_first_transition() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    service
        .mark_authorization_request_completed(authorization_oid)
        .await
        .unwrap();
    let error = service
        .mark_authorization_request_completed(authorization_oid)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23062);
}

#[tokio::test]
async fn deny_authorization_request_is_single_use_after_completion() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    service
        .mark_authorization_request_completed(authorization_oid)
        .await
        .unwrap();

    let error = service
        .deny_authorization_request(authorization_oid)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23062);
}

#[tokio::test]
async fn deny_authorization_request_is_single_use_after_first_denial() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    let denied_request = service
        .deny_authorization_request(authorization_oid)
        .await
        .unwrap();
    assert_eq!(denied_request.state, "state123");

    let error = service
        .deny_authorization_request(authorization_oid)
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23062);
}

#[tokio::test]
async fn approve_authorization_request_is_single_use_after_completion() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let authorization_oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();

    service
        .mark_authorization_request_completed(authorization_oid)
        .await
        .unwrap();

    let error = service
        .approve_authorization_request(authorization_oid, approval(Uuid::new_v4()))
        .await
        .unwrap_err();

    assert_eq!(error.code(), 23062);
}

#[tokio::test]
async fn approve_authorization_request_returns_redirect_with_code_and_state() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let redirect = service
        .approve_authorization_request(oid, approval(Uuid::new_v4()))
        .await
        .unwrap();

    let query = redirect.query().unwrap();
    assert!(query.contains("code="));
    assert!(query.contains("state=state123"));
    assert!(query.contains("session_state="));
    assert!(query.contains("iss=https%3A%2F%2F"));
}

#[tokio::test]
async fn approve_authorization_request_failure_does_not_burn_interaction() {
    let (service, request_repo) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    set_stored_request_redirect_uri_for_test(&request_repo, oid, "not a uri");

    let error = service
        .approve_authorization_request(oid, approval(Uuid::new_v4()))
        .await
        .unwrap_err();
    assert_eq!(error.code(), 23052);
    assert_eq!(completed_at_for_test(&request_repo, oid), None);

    set_stored_request_redirect_uri_for_test(
        &request_repo,
        oid,
        "https://client.example.com/callback",
    );

    let redirect = service
        .approve_authorization_request(oid, approval(Uuid::new_v4()))
        .await
        .unwrap();

    let query = redirect.query().unwrap();
    assert!(query.contains("code="));
    assert!(query.contains("state=state123"));
    assert!(completed_at_for_test(&request_repo, oid).is_some());
}

#[tokio::test]
async fn approve_code_id_token_hybrid_returns_fragment_with_code_and_id_token_hash() {
    let state = Arc::new(ClientAuthorizationState::default());
    let request_repo = Arc::new(mock_grant_artifact_repo_with_state(state.clone()));
    let consent_repo = Arc::new(mock_user_consent_repo_with_state(state));
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let key_oid = KeyOid::from_uuid(Uuid::new_v4());
    let binding_oid = Uuid::new_v4();
    let service = {
        let key_repo = hybrid_key_repo(&private_key, key_oid, binding_oid);
        AuthorizeService::new(AuthorizeServiceDependencies {
            scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
            session_repo: own_sessions(),
            management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
            rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
            client_repo: Arc::new(FoundClientRepository),
            credential_repo: Arc::new(empty_cred_repo()),
            grant_artifact_repo: request_repo.clone(),
            user_consent_repo: consent_repo,
            login_repo: Arc::new(mock_login_repo()),
            user_repo: Arc::new(user_repo_with(hybrid_user(user_oid))),
            key_repo: Arc::new(key_repo),
            provider_service: provider_service(),
            signing_algorithm_detector: test_signing_algorithm_detector(),
            data_protector: test_data_protector(),
            remote_fetcher: test_remote_fetcher(),
        })
    };

    let mut request_params = params("openid profile");
    request_params.response_type = "code id_token".to_string();
    request_params.nonce = Some("nonce-hybrid".to_string());
    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let redirect = service
        .approve_authorization_request(oid, approval(user_oid))
        .await
        .unwrap();

    assert_eq!(redirect.query(), None);
    let fragment = redirect.fragment().unwrap();
    let pairs = parse(fragment.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<HashMap<_, _>>();
    let code = pairs.get("code").unwrap();
    let id_token = pairs.get("id_token").unwrap();
    assert_eq!(pairs.get("state").map(String::as_str), Some("state123"));
    assert!(pairs.contains_key("session_state"));
    assert!(!code.is_empty());

    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let header = jwt::decode_header(id_token).unwrap();
    let (payload, _) = jwt::decode_with_verifier(id_token, &verifier).unwrap();
    assert_eq!(
        header
            .claim(JwtClaimNames::KID)
            .and_then(|value| value.as_str()),
        Some(identity_domain::openid_connect::identifier::key_id(binding_oid).as_str())
    );
    assert_eq!(
        payload.claim(JwtClaimNames::NONCE).and_then(|v| v.as_str()),
        Some("nonce-hybrid")
    );
    assert_eq!(
        payload.claim(JwtClaimNames::C_HASH).unwrap(),
        &json!(expected_hash_for_rs256(code))
    );
}

#[tokio::test]
async fn approve_implicit_flow_returns_session_state() {
    let state = Arc::new(ClientAuthorizationState::default());
    let request_repo = Arc::new(mock_grant_artifact_repo_with_state(state.clone()));
    let consent_repo = Arc::new(mock_user_consent_repo_with_state(state));
    let (private_key, _public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let key_oid = KeyOid::from_uuid(Uuid::new_v4());
    let service = {
        let binding_oid = Uuid::new_v4();
        let key_repo = hybrid_key_repo(&private_key, key_oid, binding_oid);
        AuthorizeService::new(AuthorizeServiceDependencies {
            scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
            session_repo: own_sessions(),
            management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
            rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
            client_repo: Arc::new(FoundClientRepository),
            credential_repo: Arc::new(empty_cred_repo()),
            grant_artifact_repo: request_repo,
            user_consent_repo: consent_repo,
            login_repo: Arc::new(mock_login_repo()),
            user_repo: Arc::new(user_repo_with(hybrid_user(user_oid))),
            key_repo: Arc::new(key_repo),
            provider_service: provider_service(),
            signing_algorithm_detector: test_signing_algorithm_detector(),
            data_protector: test_data_protector(),
            remote_fetcher: test_remote_fetcher(),
        })
    };

    let mut request_params = params("openid profile");
    request_params.response_type = "id_token".to_string();
    request_params.nonce = Some("nonce-implicit".to_string());
    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let redirect = service
        .approve_authorization_request(oid, approval(user_oid))
        .await
        .unwrap();

    let fragment = redirect.fragment().unwrap();
    let pairs = parse(fragment.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<HashMap<_, _>>();

    assert!(pairs.contains_key("id_token"));
    assert_eq!(pairs.get("state").map(String::as_str), Some("state123"));
    assert!(pairs.contains_key("session_state"));
}

#[tokio::test]
async fn approve_code_id_token_token_hybrid_returns_code_tokens_and_hashes() {
    let state = Arc::new(ClientAuthorizationState::default());
    let request_repo = Arc::new(mock_grant_artifact_repo_with_state(state.clone()));
    let consent_repo = Arc::new(mock_user_consent_repo_with_state(state));
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let key_oid = KeyOid::from_uuid(Uuid::new_v4());
    let service = {
        let binding_oid = Uuid::new_v4();
        let key_repo = hybrid_key_repo(&private_key, key_oid, binding_oid);
        AuthorizeService::new(AuthorizeServiceDependencies {
            scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
            session_repo: own_sessions(),
            management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
            rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
            client_repo: Arc::new(LegacyClientRepository),
            credential_repo: Arc::new(empty_cred_repo()),
            grant_artifact_repo: request_repo,
            user_consent_repo: consent_repo,
            login_repo: Arc::new(mock_login_repo()),
            user_repo: Arc::new(user_repo_with(hybrid_user(user_oid))),
            key_repo: Arc::new(key_repo),
            provider_service: provider_service(),
            signing_algorithm_detector: test_signing_algorithm_detector(),
            data_protector: test_data_protector(),
            remote_fetcher: test_remote_fetcher(),
        })
    };

    let mut request_params = params("openid profile");
    request_params.response_type = "code id_token token".to_string();
    request_params.resources = vec![API_RESOURCE.to_owned()];
    request_params.nonce = Some("nonce-hybrid".to_string());
    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let redirect = service
        .approve_authorization_request(oid, approval(user_oid))
        .await
        .unwrap();

    let fragment = redirect.fragment().unwrap();
    let pairs = parse(fragment.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<HashMap<_, _>>();
    let code = pairs.get("code").unwrap();
    let access_token = pairs.get("access_token").unwrap();
    let id_token = pairs.get("id_token").unwrap();
    assert_eq!(pairs.get("token_type").map(String::as_str), Some("Bearer"));
    assert_eq!(pairs.get("expires_in").map(String::as_str), Some("3600"));
    assert_eq!(
        pairs.get("scope").map(String::as_str),
        Some("openid profile")
    );

    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (access, _) = jwt::decode_with_verifier(access_token, &verifier).unwrap();
    assert_eq!(access.audience().unwrap(), [API_RESOURCE]);
    let (payload, _) = jwt::decode_with_verifier(id_token, &verifier).unwrap();
    assert_eq!(
        payload.audience().unwrap(),
        [identity_domain::openid_connect::identifier::client_id(TEST_CLIENT_ID).as_str()]
    );
    assert_eq!(
        payload.claim(JwtClaimNames::C_HASH).unwrap(),
        &json!(expected_hash_for_rs256(code))
    );
    assert_eq!(
        payload.claim(JwtClaimNames::AT_HASH).unwrap(),
        &json!(expected_hash_for_rs256(access_token))
    );
}

#[tokio::test]
async fn approve_code_token_hybrid_returns_code_and_access_token_without_nonce() {
    let state = Arc::new(ClientAuthorizationState::default());
    let request_repo = Arc::new(mock_grant_artifact_repo_with_state(state.clone()));
    let consent_repo = Arc::new(mock_user_consent_repo_with_state(state));
    let (private_key, _public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let key_oid = KeyOid::from_uuid(Uuid::new_v4());
    let service = {
        let binding_oid = Uuid::new_v4();
        let key_repo = hybrid_key_repo(&private_key, key_oid, binding_oid);
        AuthorizeService::new(AuthorizeServiceDependencies {
            scope_catalog: Arc::new(TestScopeCatalog(Vec::new())),
            session_repo: own_sessions(),
            management_authority_repo: TestManagementAuthorityRepository::shared(&[]),
            rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
            client_repo: Arc::new(LegacyClientRepository),
            credential_repo: Arc::new(empty_cred_repo()),
            grant_artifact_repo: request_repo,
            user_consent_repo: consent_repo,
            login_repo: Arc::new(mock_login_repo()),
            user_repo: Arc::new(user_repo_with(hybrid_user(user_oid))),
            key_repo: Arc::new(key_repo),
            provider_service: provider_service(),
            signing_algorithm_detector: test_signing_algorithm_detector(),
            data_protector: test_data_protector(),
            remote_fetcher: test_remote_fetcher(),
        })
    };

    let mut request_params = params("openid profile");
    request_params.response_type = "code token".to_string();
    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let redirect = service
        .approve_authorization_request(oid, approval(user_oid))
        .await
        .unwrap();

    let fragment = redirect.fragment().unwrap();
    let pairs = parse(fragment.as_bytes())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<HashMap<_, _>>();

    assert!(pairs.contains_key("code"));
    assert!(pairs.contains_key("access_token"));
    assert!(!pairs.contains_key("id_token"));
    assert_eq!(pairs.get("token_type").map(String::as_str), Some("Bearer"));
    assert_eq!(pairs.get("state").map(String::as_str), Some("state123"));
}

#[tokio::test]
async fn create_authorization_request_persists_login_hint() {
    let (service, _) = default_authorize_service_with_request_repo();

    let mut request_params = params("openid profile");
    request_params.login_hint = Some("alice@example.com".to_string());

    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let loaded = service.load_authorization_request(oid).await.unwrap();

    assert_eq!(loaded.login_hint.as_deref(), Some("alice@example.com"));
}

#[tokio::test]
async fn create_authorization_request_persists_prompt() {
    let (service, _) = default_authorize_service_with_request_repo();

    let mut request_params = params("openid profile");
    request_params.prompt = Some("consent login".to_string());

    let (request, _) = service.validate_request(request_params).await.unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let loaded = service.load_authorization_request(oid).await.unwrap();

    let prompt = loaded.prompt.unwrap();
    assert!(prompt.contains(&PromptValue::Consent));
    assert!(prompt.contains(&PromptValue::Login));
}

#[tokio::test]
async fn deny_authorization_request_returns_validated_request() {
    let (service, _) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    let denied_request = service.deny_authorization_request(oid).await.unwrap();

    assert_eq!(denied_request.state, "state123");
    assert_eq!(
        denied_request.redirect_uri,
        "https://client.example.com/callback"
    );
}

#[tokio::test]
async fn deny_authorization_request_failure_does_not_burn_interaction() {
    let (service, request_repo) = default_authorize_service_with_request_repo();

    let (request, _) = service
        .validate_request(params("openid profile"))
        .await
        .unwrap();
    let oid = service
        .create_authorization_request(&request)
        .await
        .unwrap();
    set_stored_request_redirect_uri_for_test(&request_repo, oid, "not a uri");

    let error = service.deny_authorization_request(oid).await.unwrap_err();
    assert_eq!(error.code(), 23052);
    assert_eq!(completed_at_for_test(&request_repo, oid), None);

    set_stored_request_redirect_uri_for_test(
        &request_repo,
        oid,
        "https://client.example.com/callback",
    );

    let denied_request = service.deny_authorization_request(oid).await.unwrap();

    assert_eq!(denied_request.state, "state123");
    assert!(completed_at_for_test(&request_repo, oid).is_some());
}

#[cfg(test)]
mod session_validation_tests {
    use std::sync::Arc;

    use identity_domain::authentication::{SessionStatus, model::Session};
    use jiff::Timestamp;

    use crate::openid_connect::tests::fixtures::mocks::session::MockSessionRepository;

    use super::*;

    #[tokio::test]
    async fn approval_rejects_a_revoked_session() {
        let (service, _) = default_authorize_service_with_request_repo();
        let session_oid = SessionOid::generate();
        let user_oid = identity_domain::user::UserOid::generate();
        let mut session_repo = MockSessionRepository::new();
        let stored_session = Session {
            oid: session_oid,
            user_oid,
            status: SessionStatus::Active,
            device_name: None,
            device_type: None,
            os_name: None,
            os_version: None,
            browser_name: None,
            browser_version: None,
            user_agent: None,
            ip_address: None,
            last_active_at: None,
            expires_at: None,
            revoked_at: Some(Timestamp::now()),
            created_at: Timestamp::now(),
            acr: None,
            acr_expires_at: None,
            amr: Vec::new(),
        };
        session_repo
            .expect_find_by_oid()
            .returning(move |_| Ok(Some(stored_session.clone())));
        let service = service.with_session_repo(Arc::new(session_repo));

        let (request, _) = service
            .validate_request(params("openid profile"))
            .await
            .unwrap();
        let oid = service
            .create_authorization_request(&request)
            .await
            .unwrap();

        let error = service
            .approve_authorization_request(
                oid,
                AuthorizationApproval {
                    session_oid,
                    ..approval(user_oid.as_uuid())
                },
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), 23062);
    }
}

#[tokio::test]
async fn sign_implicit_id_token_includes_scope_claims() {
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let user = User {
        given_name: Some("Alice".to_string()),
        family_name: Some("Example".to_string()),
        nickname: Some("alice".to_string()),
        profile: Some("users/alice".to_string()),
        updated_at: Some(Timestamp::now()),
        ..id_token_user(user_oid)
    };
    let issuer = Url::parse("https://identity.example.com").unwrap();
    let client = pairwise_implicit_client();
    let scope = ScopeSet::parse("openid profile email").unwrap();

    let token = service
        .sign_id_token(crate::openid_connect::signing::IdTokenJwtInput {
            key_id: "kid",
            private_key_pem: str::from_utf8(&private_key).unwrap(),
            alg: "RS256".parse().unwrap(),
            issuer: &issuer,
            audience: "client-1",
            client: &client,
            user: &user,
            nonce: Some("nonce-1"),
            auth_time: Some(Timestamp::now().as_second()),
            acr: None,
            amr: &["pwd".to_owned()],
            access_token: None,
            code: None,
            protected_session_id: None,
            standard_claims_scope: Some(&scope),
            claims_request: None,
        })
        .await
        .unwrap();
    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (payload, _) = jwt::decode_with_verifier(&token, &verifier).unwrap();

    assert_eq!(
        payload.subject(),
        Some(client.subject_identifier(user_oid, &issuer).as_str())
    );

    assert_eq!(
        payload.claim("name").and_then(|v| v.as_str()),
        Some("Alice Example")
    );
    assert_eq!(
        payload.claim("email").and_then(|v| v.as_str()),
        Some("alice@example.com")
    );
    assert_eq!(
        payload.claim("given_name").and_then(|v| v.as_str()),
        Some("Alice")
    );
    assert_eq!(
        payload.claim(JwtClaimNames::AZP).unwrap(),
        &json!("client-1")
    );
    assert_eq!(payload.claim(JwtClaimNames::AMR).unwrap(), &json!(["pwd"]));
}

#[tokio::test]
async fn sign_implicit_id_token_includes_id_token_essential_claims() {
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let user = id_token_user(user_oid);
    let issuer = Url::parse("https://identity.example.com").unwrap();
    let scope = ScopeSet::parse("openid").unwrap();
    let claims_request =
        crate::openid_connect::claims_wire::claims_request_from_json_value(json!({
            "id_token": {
                "name": {"essential": true}
            }
        }))
        .unwrap();

    let token = service
        .sign_id_token(crate::openid_connect::signing::IdTokenJwtInput {
            key_id: "kid",
            private_key_pem: str::from_utf8(&private_key).unwrap(),
            alg: "RS256".parse().unwrap(),
            issuer: &issuer,
            audience: "client-1",
            client: &implicit_client(),
            user: &user,
            nonce: Some("nonce-1"),
            auth_time: Some(Timestamp::now().as_second()),
            acr: None,
            amr: &["pwd".to_owned()],
            access_token: None,
            code: None,
            protected_session_id: Some("protected-session"),
            standard_claims_scope: Some(&scope),
            claims_request: Some(&claims_request),
        })
        .await
        .unwrap();
    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (payload, _) = jwt::decode_with_verifier(&token, &verifier).unwrap();

    assert_eq!(
        payload.claim("name").and_then(|v| v.as_str()),
        Some("Alice Example")
    );
    assert_eq!(
        payload.claim(JwtClaimNames::SID).unwrap(),
        &json!("protected-session")
    );
    assert_eq!(payload.claim("email"), None);
}

#[tokio::test]
async fn sign_implicit_id_token_omits_scope_claims_when_access_token_is_returned() {
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let user = id_token_user(user_oid);
    let issuer = Url::parse("https://identity.example.com").unwrap();
    let scope = ScopeSet::parse("openid profile email").unwrap();

    let _ = &scope;
    let token = service
        .sign_id_token(crate::openid_connect::signing::IdTokenJwtInput {
            key_id: "kid",
            private_key_pem: str::from_utf8(&private_key).unwrap(),
            alg: "RS256".parse().unwrap(),
            issuer: &issuer,
            audience: "client-1",
            client: &implicit_client(),
            user: &user,
            nonce: Some("nonce-1"),
            auth_time: Some(Timestamp::now().as_second()),
            acr: None,
            amr: &["pwd".to_owned()],
            access_token: Some("access-token"),
            code: None,
            protected_session_id: None,
            standard_claims_scope: None,
            claims_request: None,
        })
        .await
        .unwrap();
    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (payload, _) = jwt::decode_with_verifier(&token, &verifier).unwrap();

    assert_eq!(payload.claim("email"), None);
    assert_eq!(payload.claim("name"), None);
    assert!(payload.claim("at_hash").is_some());
}

#[tokio::test]
async fn sign_implicit_id_token_omits_scope_claims_when_code_is_returned() {
    let service = build_test_service(
        Arc::new(FoundClientRepository),
        Arc::new(empty_cred_repo()),
        Arc::new(mock_login_repo()),
    );
    let (private_key, public_key) = signing_keypair();
    let user_oid = Uuid::new_v4();
    let user = id_token_user(user_oid);
    let issuer = Url::parse("https://identity.example.com").unwrap();
    let scope = ScopeSet::parse("openid profile email").unwrap();

    let _ = &scope;
    let token = service
        .sign_id_token(crate::openid_connect::signing::IdTokenJwtInput {
            key_id: "kid",
            private_key_pem: str::from_utf8(&private_key).unwrap(),
            alg: "RS256".parse().unwrap(),
            issuer: &issuer,
            audience: "client-1",
            client: &implicit_client(),
            user: &user,
            nonce: Some("nonce-1"),
            auth_time: Some(Timestamp::now().as_second()),
            acr: None,
            amr: &["pwd".to_owned()],
            access_token: None,
            code: Some("authorization-code"),
            protected_session_id: None,
            standard_claims_scope: None,
            claims_request: None,
        })
        .await
        .unwrap();
    let verifier = RS256.verifier_from_pem(&public_key).unwrap();
    let (payload, _) = jwt::decode_with_verifier(&token, &verifier).unwrap();

    assert_eq!(payload.claim("email"), None);
    assert_eq!(payload.claim("name"), None);
    assert!(payload.claim("c_hash").is_some());
}
