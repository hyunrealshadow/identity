use std::{
    io::Error,
    sync::Arc,
    time::{Duration as TimeDuration, SystemTime},
};

use identity_domain::authentication::AuthenticationContextClass;
use jiff::{SignedDuration, Timestamp};
use josekit::{
    jws::{JwsHeader, RS256},
    jwt,
    jwt::JwtPayload,
};
use openssl::rsa::Rsa;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use url::Url;
use uuid::Uuid;

use crate::{
    application::error::{
        code::AppErrorCode,
        codes::{device::DeviceAuthorizationErrorCode, token::TokenErrorCode},
        kind::ErrorKind,
    },
    domain::{
        authentication::{LoginStatus, SessionOid, model::Login},
        client::{
            ClientCredentialData, ClientCredentialOid, ClientCredentialRecord,
            ClientCredentialSummary, ClientCredentialType, ClientOid, ClientRepository,
            OpenIdConnectClient,
        },
        client_authorization::{
            ClientAuthorization, ClientAuthorizationData, ClientAuthorizationRepositoryError,
            ClientAuthorizationType, DeviceAuthorizationRepositoryError,
            DeviceAuthorizationRequestData, DeviceRequestStatus, device_code_digest,
            format_user_code,
        },
        openid_connect::{ClientAssertionType, GrantType, TokenEndpointAuthMethod},
    },
    openid_connect::provider::OpenIdProviderSettings,
    openid_connect::{
        client_authentication::{ClientAuthenticator, ClientAuthenticatorDependencies},
        device::{
            DEVICE_VERIFICATION_PATH, DeviceAuthorizationParams, DeviceAuthorizationService,
            DeviceAuthorizationServiceDependencies, DeviceVerificationDecision,
            DeviceVerificationStatus, DeviceVerificationUser,
        },
        provider::OpenIdProviderService,
        tests::fixtures::{
            client::{
                impl_lookup_client_repository, test_client, test_metadata, test_platforms,
                test_scopes,
            },
            mocks::{MockClientCredentialRepository, MockDeviceAuthorizationRepository},
        },
    },
    setting::{
        AppSettings, DeviceAuthorizationSettings, InstallationSettings, OpenIdConnectSettings,
        Setting,
    },
};

const CLIENT_ID: Uuid = Uuid::nil();

fn provider_service() -> Arc<OpenIdProviderService> {
    Arc::new(
        crate::openid_connect::tests::fixtures::provider::test_provider(OpenIdProviderSettings {
            app: Setting::fixed(AppSettings {
                console_domain: None,
                domain: Some("https://identity.example.com".to_owned()),
                login_domain: None,
                login_client_id: None,
                console_client_id: None,
            }),
            installation: Setting::fixed(InstallationSettings {
                initialized: true,
                initialized_at: Some(Timestamp::now()),
            }),
            ..Default::default()
        }),
    )
}

struct DeviceClientRepository {
    client: OpenIdConnectClient,
}

impl_lookup_client_repository!(DeviceClientRepository, |self, _oid| Ok(Some(
    self.client.clone()
)));

fn device_client(grant_types: Vec<GrantType>, public: bool) -> OpenIdConnectClient {
    let mut metadata = test_metadata(None, public.then_some("none"));
    metadata.grant_types = Some(grant_types);
    if public {
        metadata.settings.allow_public_client_flow = true;
        metadata.token_endpoint_auth_methods = Some(vec![TokenEndpointAuthMethod::None]);
    }

    OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap()
}

fn client_secret_credential() -> ClientCredentialRecord {
    ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(CLIENT_ID),
            kind: ClientCredentialType::ClientSecret,
            hint: "token".to_owned(),
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24)),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        data: ClientCredentialData::ClientSecret {
            secret: "secret-123".to_owned(),
        },
    }
}

/// Builds the service under test around the caller's repository mocks.
fn build_service(
    client: OpenIdConnectClient,
    device_repo: Arc<MockDeviceAuthorizationRepository>,
) -> DeviceAuthorizationService {
    build_service_with_login_domain(client, device_repo, None)
}

/// Builds the service with the login application domain recorded at install
/// time.
fn build_service_with_login_domain(
    client: OpenIdConnectClient,
    device_repo: Arc<MockDeviceAuthorizationRepository>,
    login_domain: Option<&str>,
) -> DeviceAuthorizationService {
    build_service_with_credential(
        client,
        device_repo,
        DeviceAuthorizationSettings::default(),
        client_secret_credential(),
        login_domain,
    )
}

fn build_service_with_settings(
    client: OpenIdConnectClient,
    device_repo: Arc<MockDeviceAuthorizationRepository>,
    settings: DeviceAuthorizationSettings,
) -> DeviceAuthorizationService {
    build_service_with_credential(
        client,
        device_repo,
        settings,
        client_secret_credential(),
        None,
    )
}

fn build_service_with_credential(
    client: OpenIdConnectClient,
    device_repo: Arc<MockDeviceAuthorizationRepository>,
    settings: DeviceAuthorizationSettings,
    credential: ClientCredentialRecord,
    login_domain: Option<&str>,
) -> DeviceAuthorizationService {
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |_, _| Ok(vec![credential.clone()]));
    credential_repo
        .expect_record_authentication_failure()
        .returning(|_| Ok(()));

    let client_repo: Arc<dyn ClientRepository> = Arc::new(DeviceClientRepository { client });
    let authenticator = Arc::new(ClientAuthenticator::new(ClientAuthenticatorDependencies {
        client_repo: Arc::clone(&client_repo),
        credential_repo: Arc::new(credential_repo),
        provider_service: provider_service(),
    }));

    DeviceAuthorizationService::new(DeviceAuthorizationServiceDependencies {
        client_authentication: authenticator,
        client_repo,
        device_repo,
        provider_service: provider_service(),
        app: Setting::fixed(AppSettings {
            login_domain: login_domain.map(str::to_owned),
            ..AppSettings::default()
        }),
        oidc: Setting::fixed(OpenIdConnectSettings {
            device_authorization: settings,
            ..OpenIdConnectSettings::default()
        }),
    })
}

fn request_record(
    client_oid: ClientOid,
    data: DeviceAuthorizationRequestData,
    expires_at: Timestamp,
) -> ClientAuthorization {
    ClientAuthorization {
        oid: Uuid::new_v4(),
        client_oid,
        type_: ClientAuthorizationType::DeviceAuthorizationRequest,
        data: ClientAuthorizationData::DeviceAuthorizationRequest(data),
        expires_at,
        completed_at: None,
        revoked_at: None,
        created_at: Timestamp::now(),
        updated_at: None,
    }
}

/// Device repository mock that accepts one request and reports it back.
fn accepting_device_repo() -> (
    Arc<MockDeviceAuthorizationRepository>,
    UnboundedReceiver<DeviceAuthorizationRequestData>,
) {
    let (sender, receiver) = unbounded_channel();
    let mut repo = MockDeviceAuthorizationRepository::new();
    repo.expect_create_device_request()
        .returning(move |client_oid, data, expires_at| {
            let _ = sender.send(data.clone());
            Ok(request_record(client_oid, data, expires_at))
        });

    (Arc::new(repo), receiver)
}

fn params(client_secret: Option<&str>, scope: Option<&str>) -> DeviceAuthorizationParams {
    DeviceAuthorizationParams {
        resources: Vec::new(),
        client_id: Some(identity_domain::openid_connect::identifier::client_id(
            CLIENT_ID,
        )),
        client_secret: client_secret.map(str::to_owned),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
        scope: scope.map(str::to_owned),
    }
}

fn device_grant() -> Vec<GrantType> {
    vec![GrantType::DeviceCode]
}

#[tokio::test]
async fn request_returns_rfc_8628_fields_and_stores_only_the_digest() {
    let (device_repo, mut created) = accepting_device_repo();
    let service = build_service(device_client(device_grant(), false), device_repo);

    let response = service
        .authorize(params(Some("secret-123"), Some("openid offline_access")))
        .await
        .unwrap();

    assert_eq!(response.expires_in, 600);
    assert_eq!(response.interval, 5);
    assert_eq!(
        response.verification_uri,
        format!("https://identity.example.com/{DEVICE_VERIFICATION_PATH}"),
        "without an application URL the issuer host serves the page"
    );
    assert_eq!(
        response.verification_uri_complete,
        format!(
            "https://identity.example.com/{DEVICE_VERIFICATION_PATH}?user_code={}",
            response.user_code
        )
    );
    assert_eq!(response.user_code.len(), 9, "grouped as four and four");
    assert_eq!(response.user_code.chars().filter(|c| *c == '-').count(), 1);
    assert!(response.device_code.len() >= 43, "256 bits of base64url");

    let stored = created.try_recv().unwrap();
    assert_eq!(stored.status, DeviceRequestStatus::Pending);
    assert_eq!(stored.scope, "openid offline_access");
    assert_eq!(
        stored.device_code_digest,
        device_code_digest(&response.device_code)
    );
    assert!(
        !stored.device_code_digest.contains(&response.device_code),
        "the raw device code is never stored"
    );
    assert_eq!(
        stored.user_code,
        response.user_code.replace('-', ""),
        "the stored code is the normalized lookup form"
    );
}

#[tokio::test]
async fn request_scopes_and_lifetime_come_from_settings() {
    let (device_repo, mut created) = accepting_device_repo();
    let service = build_service_with_settings(
        device_client(device_grant(), false),
        device_repo,
        DeviceAuthorizationSettings {
            request_ttl_seconds: 120,
            polling_interval_seconds: 10,
        },
    );

    let response = service
        .authorize(params(Some("secret-123"), Some("openid")))
        .await
        .unwrap();

    assert_eq!(response.expires_in, 120);
    assert_eq!(response.interval, 10);

    let stored = created.try_recv().unwrap();
    assert_eq!(stored.interval_seconds, 10);
    assert!(stored.last_polled_at.is_none());
}

/// Client registered for `private_key_jwt` and the matching credential.
fn private_key_jwt_client(public_key: String) -> (OpenIdConnectClient, ClientCredentialRecord) {
    let mut metadata = test_metadata(None, Some("private_key_jwt"));
    metadata.grant_types = Some(vec![GrantType::DeviceCode]);
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap();
    let credential = ClientCredentialRecord {
        summary: ClientCredentialSummary {
            oid: ClientCredentialOid::generate(),
            client_oid: ClientOid::from_uuid(CLIENT_ID),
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
    };

    (client, credential)
}

/// An assertion as a confidential client library signs it.
fn sign_assertion(private_key: &str, client_id: Uuid) -> String {
    sign_assertion_with_audience(
        private_key,
        client_id,
        "https://identity.example.com/oauth2/token",
    )
}

fn sign_assertion_with_audience(private_key: &str, client_id: Uuid, audience: &str) -> String {
    let mut header = JwsHeader::new();
    header.set_token_type("JWT");
    let mut payload = JwtPayload::new();
    let now = SystemTime::now();
    payload.set_issuer(identity_domain::openid_connect::identifier::client_id(
        client_id,
    ));
    payload.set_subject(identity_domain::openid_connect::identifier::client_id(
        client_id,
    ));
    payload.set_audience(vec![audience]);
    payload.set_issued_at(&now);
    payload.set_expires_at(&(now + TimeDuration::from_secs(300)));
    payload.set_jwt_id(Uuid::new_v4().to_string());

    jwt::encode_with_signer(
        &payload,
        &header,
        &*RS256.signer_from_pem(private_key.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn key_pair() -> (String, String) {
    let rsa = Rsa::generate(2048).unwrap();
    let private_key = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
    let public_key = String::from_utf8(rsa.public_key_to_pem().unwrap()).unwrap();

    (private_key, public_key)
}

#[tokio::test]
async fn request_authenticates_a_jwt_client_without_a_separate_client_id() {
    let (private_key, public_key) = key_pair();
    let (client, credential) = private_key_jwt_client(public_key);
    let (device_repo, _created) = accepting_device_repo();
    let service = build_service_with_credential(
        client,
        device_repo,
        DeviceAuthorizationSettings::default(),
        credential,
        None,
    );

    let response = service
        .authorize(DeviceAuthorizationParams {
            resources: Vec::new(),
            // RFC 7523 §2.2: the assertion identifies the client on its own.
            client_assertion_type: Some(ClientAssertionType::JwtBearer),
            client_assertion: Some(sign_assertion(&private_key, CLIENT_ID)),
            ..DeviceAuthorizationParams::default()
        })
        .await
        .unwrap();

    assert_eq!(response.expires_in, 600);
    assert!(response.verification_uri.ends_with("/device"));
}

#[tokio::test]
async fn request_rejects_an_assertion_signed_by_another_key() {
    let (_, public_key) = key_pair();
    let (other_private_key, _) = key_pair();
    let (client, credential) = private_key_jwt_client(public_key);
    let service = build_service_with_credential(
        client,
        Arc::new(MockDeviceAuthorizationRepository::new()),
        DeviceAuthorizationSettings::default(),
        credential,
        None,
    );

    let error = service
        .authorize(DeviceAuthorizationParams {
            resources: Vec::new(),
            client_assertion_type: Some(ClientAssertionType::JwtBearer),
            client_assertion: Some(sign_assertion(&other_private_key, CLIENT_ID)),
            ..DeviceAuthorizationParams::default()
        })
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        TokenErrorCode::AssertionVerifyFailed.code(),
        "an assertion signed by a foreign key authenticates nothing"
    );
}

#[tokio::test]
async fn request_rejects_an_assertion_for_another_audience() {
    let (private_key, public_key) = key_pair();
    let (client, credential) = private_key_jwt_client(public_key);
    let service = build_service_with_credential(
        client,
        Arc::new(MockDeviceAuthorizationRepository::new()),
        DeviceAuthorizationSettings::default(),
        credential,
        None,
    );
    let foreign_audience = sign_assertion_with_audience(
        &private_key,
        CLIENT_ID,
        "https://other.example.com/oauth2/token",
    );

    let error = service
        .authorize(DeviceAuthorizationParams {
            resources: Vec::new(),
            client_assertion_type: Some(ClientAssertionType::JwtBearer),
            client_assertion: Some(foreign_audience),
            ..DeviceAuthorizationParams::default()
        })
        .await
        .unwrap_err();

    assert_eq!(error.code(), TokenErrorCode::AssertionAudMismatch.code());
}

#[tokio::test]
async fn request_requires_client_id() {
    let service = build_service(
        device_client(device_grant(), false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service
        .authorize(DeviceAuthorizationParams::default())
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        24001,
        "client identification without an assertion is missing a client_id"
    );
}

#[tokio::test]
async fn confidential_client_without_credentials_is_rejected() {
    let service = build_service(
        device_client(device_grant(), false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service.authorize(params(None, None)).await.unwrap_err();

    assert_eq!(error.code(), 24031, "client authentication is required");
}

#[tokio::test]
async fn confidential_client_with_wrong_secret_is_rejected() {
    let service = build_service(
        device_client(device_grant(), false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service
        .authorize(params(Some("wrong-secret"), None))
        .await
        .unwrap_err();

    assert_eq!(error.code(), 24030);
}

#[tokio::test]
async fn registered_public_client_authenticates_with_client_id_only() {
    let (device_repo, _created) = accepting_device_repo();
    let service = build_service(device_client(device_grant(), true), device_repo);

    let response = service.authorize(params(None, None)).await.unwrap();

    assert!(!response.device_code.is_empty());
}

#[tokio::test]
async fn client_without_device_grant_is_rejected() {
    let service = build_service(
        device_client(vec![GrantType::AuthorizationCode], false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service
        .authorize(params(Some("secret-123"), None))
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::GrantNotAllowed.code()
    );
}

#[tokio::test]
async fn scope_must_be_assigned_to_the_client() {
    let service = build_service(
        device_client(device_grant(), false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service
        .authorize(params(Some("secret-123"), Some("openid user.write")))
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::ScopeNotAssignedToClient.code()
    );
}

#[tokio::test]
async fn unparsable_scope_is_rejected() {
    let service = build_service(
        device_client(device_grant(), false),
        Arc::new(MockDeviceAuthorizationRepository::new()),
    );

    let error = service
        .authorize(params(Some("secret-123"), Some("openid unknown_scope")))
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::ScopeInvalid.code()
    );
}

#[tokio::test]
async fn management_scopes_are_rejected_at_device_request_issuance() {
    let mut metadata = test_metadata(None, None);
    metadata.grant_types = Some(device_grant());
    let client = OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(CLIENT_ID)),
        metadata,
        test_platforms(),
        vec!["openid".to_owned(), "management.user.read".to_owned()],
    )
    .unwrap();
    let service = build_service(client, Arc::new(MockDeviceAuthorizationRepository::new()));

    let error = service
        .authorize(params(
            Some("secret-123"),
            Some("openid management.user.read"),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::ScopeInvalid.code()
    );
}

#[tokio::test]
async fn management_scopes_are_rejected_at_device_approval() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid management.user.read",
        Timestamp::now() + SignedDuration::from_mins(5),
    );
    let login = bound_login(&mut record);
    let service = build_service(
        device_client(device_grant(), false),
        device_repo_with(record),
    );

    let error = service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Approve,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::ScopeInvalid.code()
    );
}

#[tokio::test]
async fn user_code_collision_is_retried() {
    let (sender, mut receiver) = unbounded_channel();
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    device_repo
        .expect_create_device_request()
        .times(1)
        .returning(|_, _, _| Err(DeviceAuthorizationRepositoryError::UserCodeConflict));
    device_repo
        .expect_create_device_request()
        .returning(move |client_oid, data, expires_at| {
            let _ = sender.send(data.clone());
            Ok(request_record(client_oid, data, expires_at))
        });
    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    let response = service
        .authorize(params(Some("secret-123"), None))
        .await
        .unwrap();

    assert!(receiver.try_recv().is_ok(), "the request was retried");
    assert!(!response.user_code.is_empty());
}

#[tokio::test]
async fn storage_failures_surface_as_server_errors() {
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    device_repo
        .expect_create_device_request()
        .returning(|_, _, _| {
            Err(DeviceAuthorizationRepositoryError::QueryFailed(Box::new(
                ClientAuthorizationRepositoryError::QueryFailed(Box::new(Error::other(
                    "database unavailable",
                ))),
            )))
        });
    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    let error = service
        .authorize(params(Some("secret-123"), None))
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::StoreRequestFailed.code()
    );
    assert!(matches!(error.kind(), ErrorKind::Internal));
}

fn skip_consent_device_client() -> OpenIdConnectClient {
    let mut metadata = test_metadata(None, Some("client_secret_basic"));
    metadata.grant_types = Some(vec![GrantType::DeviceCode]);
    metadata.settings.skip_consent = true;
    metadata.client_uri = Some(Url::parse("https://client.example.com").unwrap());
    metadata.logo_uri = Some(Url::parse("https://client.example.com/logo.png").unwrap());

    OpenIdConnectClient::new(
        test_client(ClientOid::from_uuid(CLIENT_ID)),
        metadata,
        test_platforms(),
        test_scopes(),
    )
    .unwrap()
}

fn pending_record(user_code: &str, scope: &str, expires_at: Timestamp) -> ClientAuthorization {
    request_record(
        ClientOid::from_uuid(CLIENT_ID),
        DeviceAuthorizationRequestData {
            resources: Vec::new(),
            scope: scope.to_owned(),
            device_code_digest: device_code_digest("device-code"),
            claimed_login_oid: None,
            user_code: user_code.to_owned(),
            user_code_display: format_user_code(user_code),
            interval_seconds: 5,
            slow_down_seconds: 0,
            last_polled_at: None,
            status: DeviceRequestStatus::Pending,
            approval: None,
            denied_by_user_oid: None,
            decided_at: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
        },
        expires_at,
    )
}

/// The authenticated login of [`verification_user`] that `record` is bound to.
fn bound_login(record: &mut ClientAuthorization) -> Login {
    let login = Login {
        oid: identity_domain::authentication::LoginOid::generate(),
        client_oid: CLIENT_ID,
        client_authorization_oid: record.oid,
        session_oid: Some(SessionOid::generate()),
        user_oid: Some(identity_domain::user::UserOid::from_uuid(
            verification_user().user_oid,
        )),
        submitted_identifier: None,
        status: LoginStatus::AUTHENTICATED,
        failed_attempts: 0,
        created_at: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_mins(10),
        acr: Some(AuthenticationContextClass::SingleFactor),
        requested_acr_values: Vec::new(),
        amr: vec!["pwd".to_owned()],
    };
    let ClientAuthorizationData::DeviceAuthorizationRequest(data) = &mut record.data else {
        panic!("a device request");
    };
    data.claimed_login_oid = Some(login.oid.as_uuid());
    login
}

fn device_repo_with(record: ClientAuthorization) -> Arc<MockDeviceAuthorizationRepository> {
    let mut repo = MockDeviceAuthorizationRepository::new();
    let bound = record.clone();
    repo.expect_find_device_request_by_oid()
        .returning(move |_| Ok(Some(bound.clone())));
    repo.expect_find_active_device_request_by_user_code()
        .returning(move |_| Ok(Some(record.clone())));

    Arc::new(repo)
}

fn verification_user() -> DeviceVerificationUser {
    DeviceVerificationUser {
        user_oid: Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap(),
        auth_time: Some(1_700_000_000),
        acr: Some(AuthenticationContextClass::SingleFactor),
        amr: vec!["pwd".to_owned()],
    }
}

#[tokio::test]
async fn describe_reports_the_pending_request_to_the_user() {
    let record = pending_record(
        "WDJBMJHT",
        "openid profile",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let service = build_service(
        device_client(device_grant(), false),
        device_repo_with(record),
    );

    let description = service.describe_verification("wdjb-mjht").await.unwrap();

    assert_eq!(description.status, DeviceVerificationStatus::Pending);
    assert_eq!(description.user_code, "WDJB-MJHT");
    assert_eq!(description.client_name, "Example RP");
    assert_eq!(description.scopes, vec!["openid", "profile"]);
    assert!(
        description.consent_required,
        "a normal client needs a per-request consent"
    );
}

#[tokio::test]
async fn describe_never_changes_authorization_state() {
    let record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    // A trusted client would be auto approved by an eager implementation; the
    // mock panics if the read path calls the approve transition at all.
    let service = build_service(skip_consent_device_client(), device_repo_with(record));

    let description = service.describe_verification("WDJBMJHT").await.unwrap();

    assert_eq!(
        description.status,
        DeviceVerificationStatus::Pending,
        "a GET style lookup must not approve the request"
    );
    assert!(
        !description.consent_required,
        "the UI may approve a trusted client without asking the user"
    );
    assert_eq!(
        description.client_uri.as_deref(),
        Some("https://client.example.com/")
    );
}

#[tokio::test]
async fn trusted_clients_still_approve_through_the_decision_path() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let login = bound_login(&mut record);
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    let record_for_lookup = record.clone();
    device_repo
        .expect_find_device_request_by_oid()
        .returning(move |_| Ok(Some(record_for_lookup.clone())));
    let (sender, mut approvals) = unbounded_channel();
    device_repo
        .expect_approve_device_request()
        .returning(move |_, approval, _| {
            let _ = sender.send(approval.clone());
            Ok(Some(approval.device_authorization_oid))
        });

    let service = build_service(skip_consent_device_client(), Arc::new(device_repo));

    service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Approve,
        )
        .await
        .unwrap();

    let approval = approvals.try_recv().unwrap();
    assert_eq!(approval.user_oid, verification_user().user_oid.to_string());
    assert_eq!(approval.approved_scope, "openid");
}

#[tokio::test]
async fn decide_approves_with_the_session_authentication_context() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid profile",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let login = bound_login(&mut record);
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    let record_for_lookup = record.clone();
    device_repo
        .expect_find_device_request_by_oid()
        .returning(move |_| Ok(Some(record_for_lookup.clone())));
    let (sender, mut approvals) = unbounded_channel();
    device_repo
        .expect_approve_device_request()
        .returning(move |_, approval, _| {
            let _ = sender.send(approval.clone());
            Ok(Some(approval.device_authorization_oid))
        });

    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Approve,
        )
        .await
        .unwrap();

    let approval = approvals.try_recv().unwrap();
    assert_eq!(approval.user_oid, verification_user().user_oid.to_string());
    assert_eq!(approval.auth_time, Some(1_700_000_000));
    assert_eq!(approval.acr, Some(AuthenticationContextClass::SingleFactor));
    assert_eq!(approval.amr, vec!["pwd".to_owned()]);
    assert_eq!(approval.approved_scope, "openid profile");
}

#[tokio::test]
async fn decide_denies_the_request() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let login = bound_login(&mut record);
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    device_repo
        .expect_find_device_request_by_oid()
        .returning(move |_| Ok(Some(record.clone())));
    let (sender, mut denials) = unbounded_channel();
    device_repo
        .expect_deny_device_request()
        .returning(move |_, user_oid, _| {
            let _ = sender.send(user_oid);
            Ok(true)
        });

    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Deny,
        )
        .await
        .unwrap();

    assert_eq!(denials.try_recv().unwrap(), verification_user().user_oid);
}

#[tokio::test]
async fn only_the_login_bound_to_the_request_can_decide_it() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let login = bound_login(&mut record);
    let service = build_service(
        device_client(device_grant(), false),
        device_repo_with(record),
    );

    let mut other_login = login.clone();
    other_login.oid = identity_domain::authentication::LoginOid::generate();
    let mut unauthenticated = login.clone();
    unauthenticated.status = LoginStatus::IDENTIFIER_VERIFIED;
    let mut other_user = login;
    other_user.user_oid = Some(identity_domain::user::UserOid::generate());
    for login in [other_login, unauthenticated, other_user] {
        let error = service
            .decide_login(
                &login,
                &verification_user(),
                DeviceVerificationDecision::Approve,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            DeviceAuthorizationErrorCode::VerificationLoginRequired.code()
        );
    }
}

#[tokio::test]
async fn decide_is_rejected_when_another_decision_won_the_race() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() + SignedDuration::from_mins(10),
    );
    let login = bound_login(&mut record);
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    device_repo
        .expect_find_device_request_by_oid()
        .returning(move |_| Ok(Some(record.clone())));
    device_repo
        .expect_approve_device_request()
        .returning(|_, _, _| Ok(None));

    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    let error = service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Approve,
        )
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::RequestAlreadyDecided.code()
    );
}

#[tokio::test]
async fn expired_requests_cannot_be_decided() {
    let mut record = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() - SignedDuration::from_secs(1),
    );
    let login = bound_login(&mut record);
    let unclaimed = pending_record(
        "WDJBMJHT",
        "openid",
        Timestamp::now() - SignedDuration::from_secs(1),
    );
    let service = build_service(
        device_client(device_grant(), false),
        device_repo_with(record),
    );

    let error = service
        .decide_login(
            &login,
            &verification_user(),
            DeviceVerificationDecision::Approve,
        )
        .await
        .unwrap_err();

    assert_eq!(
        error.code(),
        DeviceAuthorizationErrorCode::RequestExpired.code()
    );

    let service = build_service(
        device_client(device_grant(), false),
        device_repo_with(unclaimed),
    );
    let description = service.describe_verification("WDJBMJHT").await.unwrap();
    assert_eq!(description.status, DeviceVerificationStatus::Expired);
}

#[tokio::test]
async fn unknown_and_malformed_user_codes_are_rejected() {
    let mut device_repo = MockDeviceAuthorizationRepository::new();
    device_repo
        .expect_find_active_device_request_by_user_code()
        .returning(|_| Ok(None));
    let service = build_service(device_client(device_grant(), false), Arc::new(device_repo));

    let unknown = service.describe_verification("WDJBMJHT").await.unwrap_err();
    assert_eq!(
        unknown.code(),
        DeviceAuthorizationErrorCode::UserCodeNotFound.code()
    );

    // "WDJ" normalizes to fewer characters than a code can have; the lookup
    // never reaches the database.
    let malformed = service.describe_verification("WDJ").await.unwrap_err();
    assert_eq!(
        malformed.code(),
        DeviceAuthorizationErrorCode::UserCodeNotFound.code()
    );
}

#[tokio::test]
async fn verification_uri_points_at_the_login_application() {
    let (device_repo, _created) = accepting_device_repo();
    let service = build_service_with_login_domain(
        device_client(device_grant(), false),
        device_repo,
        Some("https://login.example.com"),
    );

    let response = service
        .authorize(params(Some("secret-123"), Some("openid")))
        .await
        .unwrap();

    assert_eq!(
        response.verification_uri, "https://login.example.com/device",
        "the login application renders the verification page, wherever it runs"
    );
    assert_eq!(
        response.verification_uri_complete,
        format!(
            "https://login.example.com/device?user_code={}",
            response.user_code
        )
    );
}

#[tokio::test]
async fn verification_uri_falls_back_to_the_issuer_host() {
    let (device_repo, _created) = accepting_device_repo();
    let service = build_service(device_client(device_grant(), false), device_repo);

    let response = service
        .authorize(params(Some("secret-123"), Some("openid")))
        .await
        .unwrap();

    assert_eq!(
        response.verification_uri, "https://identity.example.com/device",
        "an installation without a login domain still answers with a URI"
    );
}

#[tokio::test]
async fn a_malformed_login_domain_fails_the_request() {
    let (device_repo, _created) = accepting_device_repo();
    let service = build_service_with_login_domain(
        device_client(device_grant(), false),
        device_repo,
        Some("not a url"),
    );

    let error = service
        .authorize(params(Some("secret-123"), Some("openid")))
        .await
        .unwrap_err();

    assert_eq!(error.code(), 26023);
}
