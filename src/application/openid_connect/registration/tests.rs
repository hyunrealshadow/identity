use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use identity_domain::secret::held;
use identity_domain::{
    authorization::{ACCOUNT_SELF_SERVICE_SCOPES, STANDARD_OIDC_SCOPES},
    client::GrantType,
    client::{
        Client, ClientCredentialData, ClientCredentialOid, ClientCredentialRecord,
        ClientCredentialSummary, ClientCredentialType, ClientOid, ClientProtocol, ClientRepository,
        OpenIdConnectClient, OpenIdConnectClientMetadata, OpenIdConnectClientPlatform,
        OpenIdConnectClientPlatformType, OpenIdConnectClientRegistration, RegistrationCredential,
    },
    key::PublicJwk,
    oauth_grant::ResponseType,
    protocol::{TokenEndpointAuthMethod, scope},
};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, from_value, json, to_value};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use url::Url;
use uuid::Uuid;

use super::service::choose_effective_jwks;
use super::validation::sector_redirect_uris_include_registered_redirects;
use crate::{
    openid_connect::{
        registration::{
            DynamicClientRegistrationRequest, DynamicClientRegistrationService,
            DynamicClientUpdateRequest,
        },
        settings::{DynamicRegistrationSettings, OpenIdConnectSettings},
        tests::fixtures::{
            mocks::{MockClientCredentialRepository, MockClientRepository},
            rbac::TestAuthorityQueryRepository,
            scope_catalog::TestScopeCatalog,
        },
    },
    setting::Setting,
};

#[cfg(not(feature = "oidc-conformance"))]
use super::DynamicClientJwks;

fn registration_settings(enabled: bool) -> Setting<OpenIdConnectSettings> {
    Setting::fixed(OpenIdConnectSettings {
        dynamic_registration: DynamicRegistrationSettings { enabled },
        ..OpenIdConnectSettings::default()
    })
}

/// A service with the registerable scopes and no stored credentials.
fn registration_service_with(
    oidc: crate::setting::Setting<crate::openid_connect::settings::OpenIdConnectSettings>,
    repo: Arc<dyn ClientRepository>,
) -> DynamicClientRegistrationService {
    let mut credentials = MockClientCredentialRepository::new();
    credentials
        .expect_find_active_by_client_oid_and_type()
        .returning(|_, _| Ok(Vec::new()));
    let scopes = STANDARD_OIDC_SCOPES
        .iter()
        .chain(ACCOUNT_SELF_SERVICE_SCOPES.iter())
        .filter(|code| !scope::is_scope_pattern(code))
        .map(|code| (*code).to_owned())
        .collect();
    DynamicClientRegistrationService::new(
        oidc,
        repo,
        Arc::new(credentials),
        Arc::new(
            TestAuthorityQueryRepository::default()
                .with_scope_catalog(Arc::new(TestScopeCatalog(scopes))),
        ),
        crate::secret::testing::test_sealer(),
    )
}

#[tokio::test]
async fn public_registration_never_self_declares_api_scopes() {
    let captured = Arc::new(Mutex::new(None));
    let repo = Arc::new(capturing_registration_repo(
        captured.clone(),
        Arc::new(Mutex::new(Vec::new())),
    ));
    let service =
        registration_service_with(registration_settings(true), repo).with_authority_repo(Arc::new(
            TestAuthorityQueryRepository::default().with_scope_catalog(Arc::new(TestScopeCatalog(
                vec![
                    "openid".into(),
                    "profile".into(),
                    "self.read".into(),
                    "orders.read".into(),
                ],
            ))),
        ));
    for scope in [
        "openid missing",
        "openid orders\tread",
        "openid orders.read",
        "user.read",
    ] {
        let request = from_value(
            json!({"redirect_uris": ["https://rp.example.com/callback"], "scope": scope}),
        )
        .unwrap();
        let error = service.register(request, &issuer()).await.unwrap_err();
        assert_eq!(error.code(), 25009, "{scope}");
        assert!(captured.lock().unwrap().is_none(), "{scope}");
    }
    let request = from_value(json!({
        "redirect_uris": ["https://rp.example.com/callback"],
        "scope": "openid profile self.read self.read"
    }))
    .unwrap();
    let response = service.register(request, &issuer()).await.unwrap();
    let expected = ["self.read", "openid", "profile"]
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        response
            .scope
            .as_deref()
            .unwrap()
            .split(' ')
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!(
        captured
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .assigned_scopes
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        expected
    );
}

/// Creates a MockClientRepository that captures the
/// registration passed to `create` and supports setting a found client and
/// tracking deletions.
fn capturing_registration_repo(
    captured: Arc<Mutex<Option<OpenIdConnectClientRegistration>>>,
    deleted: Arc<Mutex<Vec<ClientOid>>>,
) -> MockClientRepository {
    let mut mock = MockClientRepository::new();
    let c = captured.clone();
    mock.expect_register()
        .returning(move |registration: OpenIdConnectClientRegistration| {
            *c.lock().unwrap() = Some(registration);
            Ok(ClientOid::from_uuid(
                Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            ))
        });
    // find_by_registration_access_token: default returns None (no client found)
    // Tests that need a found client will set up their own mock.
    mock.expect_find_by_registration_access_token()
        .returning(|_client_oid: ClientOid, _token: &str| Ok(None));
    let d = deleted.clone();
    mock.expect_delete_registration_by_oid()
        .returning(move |client_oid: ClientOid| {
            d.lock().unwrap().push(client_oid);
            Ok(())
        });
    mock
}

fn issuer() -> Url {
    Url::parse("https://identity.example.com").unwrap()
}

fn registered_client(client_oid: ClientOid) -> OpenIdConnectClient {
    registered_client_with_built_in(client_oid, false)
}

fn registered_client_with_built_in(client_oid: ClientOid, built_in: bool) -> OpenIdConnectClient {
    OpenIdConnectClient::new(
        Client {
            oid: client_oid,
            protocol: ClientProtocol::OpenIdConnect,
            name: "Dynamic Client".to_owned(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in,
            enabled: true,
            version: Uuid::nil(),
            created_at: Timestamp::now(),
            updated_at: None,
        },
        registered_metadata(),
        vec![OpenIdConnectClientPlatform {
            platform: OpenIdConnectClientPlatformType::Web,
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
        }],
        vec!["openid".to_owned()],
    )
    .unwrap()
}

fn registered_client_with_auth_method(
    client_oid: ClientOid,
    method: TokenEndpointAuthMethod,
) -> OpenIdConnectClient {
    let mut metadata = registered_metadata();
    metadata.token_endpoint_auth_methods = Some(vec![method]);
    OpenIdConnectClient::new(
        Client {
            oid: client_oid,
            protocol: ClientProtocol::OpenIdConnect,
            name: "Dynamic Client".to_owned(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version: Uuid::nil(),
            created_at: Timestamp::now(),
            updated_at: None,
        },
        metadata,
        vec![OpenIdConnectClientPlatform {
            platform: OpenIdConnectClientPlatformType::Web,
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
        }],
        vec!["openid".to_owned()],
    )
    .unwrap()
}

fn registered_metadata() -> OpenIdConnectClientMetadata {
    OpenIdConnectClientMetadata {
        post_logout_redirect_uris: None,
        frontchannel_logout_uri: None,
        frontchannel_logout_session_required: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: None,
        response_types: None,
        grant_types: None,
        contacts: None,
        logo_uri: None,
        client_uri: None,
        policy_uri: None,
        tos_uri: None,
        sector_identifier_uri: None,
        subject_type: None,
        id_token_signed_response_algs: None,
        id_token_encrypted_response_algs: None,
        id_token_encrypted_response_encs: None,
        userinfo_signed_response_algs: None,
        userinfo_encrypted_response_algs: None,
        userinfo_encrypted_response_encs: None,
        request_object_signing_algs: None,
        request_object_encryption_algs: None,
        request_object_encryption_encs: None,
        token_endpoint_auth_methods: None,
        token_endpoint_auth_signing_algs: None,
        default_max_age: None,
        require_auth_time: None,
        default_acr_values: None,
        initiate_login_uri: None,
        request_uris: None,
        settings: Default::default(),
    }
}

fn active_client_secret(
    oid: ClientCredentialOid,
    client_oid: ClientOid,
    secret: &str,
    expires_at: Timestamp,
) -> ClientCredentialRecord {
    crate::client::credential::sealed_secret_record(
        ClientCredentialSummary {
            oid,
            client_oid,
            kind: ClientCredentialType::ClientSecret,
            hint: "••••".to_owned(),
            expires_at: Some(expires_at),
            revoked_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        secret.to_owned(),
    )
}

/// The secrets a registration adds, opened.
fn new_secrets(credentials: &[RegistrationCredential]) -> Vec<String> {
    credentials
        .iter()
        .filter_map(|credential| match credential {
            RegistrationCredential::New(credential) => {
                match crate::secret::testing::test_sealer()
                    .open_record(credential.oid.as_uuid(), held(credential.data.clone()))
                    .unwrap()
                {
                    ClientCredentialData::ClientSecret { secret } => Some(secret),
                    _ => None,
                }
            }
            RegistrationCredential::Keep(_) => None,
        })
        .collect()
}

/// The credentials a registration keeps.
fn kept(credentials: &[RegistrationCredential]) -> Vec<ClientCredentialOid> {
    credentials
        .iter()
        .filter_map(|credential| match credential {
            RegistrationCredential::Keep(oid) => Some(*oid),
            RegistrationCredential::New(_) => None,
        })
        .collect()
}

#[tokio::test]
async fn register_rejects_requests_when_dynamic_registration_is_disabled() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(false), repo.clone());

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25000);
    assert!(captured.lock().unwrap().is_none());
}

#[tokio::test]
async fn dynamic_registration_does_not_expose_internal_oauth_version() {
    for request_includes_internal_field in [false, true] {
        let captured = Arc::new(Mutex::new(None));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
        let service = registration_service_with(registration_settings(true), repo);

        let mut registration_json = json!({
            "redirect_uris": ["https://rp.example.com/callback"],
        });
        if request_includes_internal_field {
            registration_json["oauth_version"] = json!("2.1");
        }
        let request: DynamicClientRegistrationRequest = from_value(registration_json).unwrap();
        let response = service.register(request, &issuer()).await.unwrap();

        assert!(to_value(&response).unwrap()["oauth_version"].is_null());
        assert_eq!(
            captured
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .metadata
                .settings
                .oauth_version,
            None
        );
    }
}

#[tokio::test]
async fn registration_only_allows_http_for_localhost_or_native_loopback() {
    for (application_type, redirect_uri, allowed) in [
        ("web", "http://localhost:3000/callback", true),
        ("web", "http://localhost:53000", true),
        ("web", "http://app.localhost:3000/callback", false),
        ("web", "http://rp.example.com/callback", false),
        ("web", "http://localhost.evil.test:3000/callback", false),
        ("web", "http://127.0.0.1:3000/callback", false),
        ("native", "http://127.0.0.1:3000/callback", true),
        ("native", "http://localhost:53000/callback", true),
        ("native", "http://app.localhost:3000/callback", false),
        ("native", "com.example.app:/callback", true),
        ("native", "javascript:alert(1)", false),
        ("native", "data:text/html,callback", false),
        ("native", "blob:https://rp.example.com/callback", false),
        ("native", "file:///callback", false),
    ] {
        let captured = Arc::new(Mutex::new(None));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
        let service = registration_service_with(registration_settings(true), repo);
        let result = service
            .register(
                DynamicClientRegistrationRequest {
                    application_type: Some(application_type.to_owned()),
                    redirect_uris: vec![redirect_uri.to_owned()],
                    ..DynamicClientRegistrationRequest::default()
                },
                &issuer(),
            )
            .await;
        assert_eq!(result.is_ok(), allowed, "{redirect_uri}");
        if allowed {
            let response = result.unwrap();
            assert_eq!(response.redirect_uris[0], redirect_uri);
            assert_eq!(
                captured.lock().unwrap().as_ref().unwrap().platforms[0].redirect_uris[0],
                redirect_uri
            );
        }
        assert_eq!(
            captured.lock().unwrap().is_some(),
            allowed,
            "{redirect_uri}"
        );
    }
}

#[tokio::test]
async fn register_maps_supported_client_metadata_and_generates_secret() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                response_types: Some(vec!["code".to_owned()]),
                grant_types: Some(vec![
                    "authorization_code".to_owned(),
                    "refresh_token".to_owned(),
                ]),
                application_type: Some("web".to_owned()),
                contacts: Some(vec!["ops@example.com".to_owned()]),
                client_name: Some("Example RP".to_owned()),
                logo_uri: Some(Url::parse("https://rp.example.com/logo.png").unwrap()),
                client_uri: Some(Url::parse("https://rp.example.com").unwrap()),
                policy_uri: Some(Url::parse("https://rp.example.com/policy").unwrap()),
                tos_uri: Some(Url::parse("https://rp.example.com/tos").unwrap()),
                post_logout_redirect_uris: Some(vec![
                    Url::parse("https://rp.example.com/logout").unwrap(),
                ]),
                frontchannel_logout_uri: Some(
                    Url::parse("https://rp.example.com/frontchannel_logout").unwrap(),
                ),
                frontchannel_logout_session_required: Some(true),
                backchannel_logout_uri: Some(
                    Url::parse("https://rp.example.com/backchannel_logout").unwrap(),
                ),
                backchannel_logout_session_required: Some(true),
                subject_type: Some("pairwise".to_owned()),
                id_token_signed_response_alg: Some("ES256".to_owned()),
                token_endpoint_auth_method: Some("client_secret_jwt".to_owned()),
                token_endpoint_auth_signing_alg: Some("HS256".to_owned()),
                default_max_age: Some(3600),
                require_auth_time: Some(true),
                default_acr_values: Some(vec!["aal2".to_owned()]),
                initiate_login_uri: Some(Url::parse("https://rp.example.com/login").unwrap()),
                request_uris: Some(vec![
                    Url::parse("https://rp.example.com/request.jwt").unwrap(),
                ]),
                scope: Some("openid profile email".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.client_id,
        identity_domain::protocol::identifier::client_id(
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
        )
    );
    assert!(response.registration_access_token.is_some());
    assert_eq!(
        response.registration_client_uri.unwrap().as_str(),
        format!(
            "https://identity.example.com/oauth2/clients/{}",
            identity_domain::protocol::identifier::client_id(
                Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap()
            )
        )
    );
    assert_eq!(response.client_name.as_deref(), Some("Example RP"));
    assert_eq!(
        response.initiate_login_uri.as_ref().unwrap().as_str(),
        "https://rp.example.com/login"
    );
    assert_eq!(
        response.token_endpoint_auth_method.as_deref(),
        Some("client_secret_jwt")
    );
    assert!(
        response
            .client_secret
            .as_ref()
            .is_some_and(|value| value.len() >= 32)
    );
    assert!(response.client_secret_expires_at.is_some());

    let captured_val = captured.lock().unwrap().clone().unwrap();
    assert_eq!(captured_val.client.name, "Example RP");
    assert_eq!(captured_val.metadata.settings.oauth_version, None);
    assert_eq!(captured_val.platforms[0].platform.to_string(), "web");
    assert_eq!(
        captured_val.metadata.subject_type.unwrap().to_string(),
        "pairwise"
    );
    assert_eq!(
        captured_val.metadata.post_logout_redirect_uris.unwrap()[0].as_str(),
        "https://rp.example.com/logout"
    );
    assert_eq!(
        captured_val.metadata.initiate_login_uri.unwrap().as_str(),
        "https://rp.example.com/login"
    );
    assert_eq!(
        captured_val
            .assigned_scopes
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        ["email", "openid", "profile"]
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(
        new_secrets(&captured_val.credentials),
        vec![response.client_secret.clone().unwrap()]
    );
    assert!(!captured_val.registration_access_token.is_empty());
}

#[tokio::test]
async fn register_defaults_to_openid_scope_when_scope_is_omitted() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    let captured_val = captured.lock().unwrap().clone().unwrap();
    if cfg!(feature = "oidc-conformance") {
        assert_eq!(
            response.scope.as_deref(),
            Some("address email offline_access openid phone profile")
        );
        assert_eq!(
            captured_val.assigned_scopes,
            vec![
                "address",
                "email",
                "offline_access",
                "openid",
                "phone",
                "profile"
            ]
        );
    } else {
        assert_eq!(response.scope.as_deref(), Some("openid"));
        assert_eq!(captured_val.assigned_scopes, vec!["openid"]);
    }
}

#[tokio::test]
async fn register_rejects_non_https_initiate_login_uri() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                initiate_login_uri: Some(Url::parse("http://rp.example.com/login").unwrap()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
    assert!(captured.lock().unwrap().is_none());
}

#[tokio::test]
async fn register_accepts_supported_request_object_encryption_metadata() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);

    service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                request_object_encryption_alg: Some("RSA-OAEP-256".to_owned()),
                request_object_encryption_enc: Some("A256GCM".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    let registration = captured.lock().unwrap().clone().unwrap();
    assert_eq!(
        registration
            .metadata
            .request_object_encryption_algs
            .as_ref()
            .and_then(|values| values.first())
            .map(|value| value.as_str()),
        Some("RSA-OAEP-256")
    );
    assert_eq!(
        registration
            .metadata
            .request_object_encryption_encs
            .as_ref()
            .and_then(|values| values.first())
            .map(|value| value.as_str()),
        Some("A256GCM")
    );
}

#[tokio::test]
async fn register_rejects_invalid_request_object_encryption_metadata() {
    for request in [
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            request_object_encryption_alg: Some("RSA1_5".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            request_object_encryption_alg: Some("RSA-OAEP".to_owned()),
            request_object_encryption_enc: Some("unsupported".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            request_object_encryption_enc: Some("A128GCM".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        // HPKE Integrated Encryption carries no "enc", and "int" is none.
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            request_object_encryption_alg: Some("HPKE-12".to_owned()),
            request_object_encryption_enc: Some("A256GCM".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            request_object_encryption_alg: Some("HPKE-12".to_owned()),
            request_object_encryption_enc: Some("int".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            id_token_encrypted_response_alg: Some("HPKE-9".to_owned()),
            id_token_encrypted_response_enc: Some("A256GCM".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            userinfo_encrypted_response_alg: Some("HPKE-13".to_owned()),
            userinfo_encrypted_response_enc: Some("A128GCM".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
    ] {
        let captured = Arc::new(Mutex::new(None));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
        let service = registration_service_with(registration_settings(true), repo);

        let error = service.register(request, &issuer()).await.unwrap_err();

        assert_eq!(error.code(), 25009);
        assert!(captured.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn register_rejects_invalid_request_object_signing_algorithm() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                request_object_signing_alg: Some("unsupported".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
    assert!(captured.lock().unwrap().is_none());
}

#[tokio::test]
async fn register_rejects_unsafe_sector_identifier_uri_before_fetch() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                sector_identifier_uri: Some(Url::parse("https://localhost/sector.json").unwrap()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
    assert!(captured.lock().unwrap().is_none());
}

#[tokio::test]
async fn register_rejects_unsafe_jwks_uri_before_fetch() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                jwks_uri: Some(Url::parse("https://127.0.0.1/jwks.json").unwrap()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25004);
    assert!(captured.lock().unwrap().is_none());
}

#[tokio::test]
async fn delete_removes_client_found_by_registration_access_token() {
    let client_oid =
        ClientOid::from_uuid(Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap());
    let found_client = Arc::new(Mutex::new(Some(registered_client(client_oid))));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let mut repo = MockClientRepository::new();
    let fc = found_client.clone();
    repo.expect_find_by_registration_access_token()
        .returning(move |_client_oid: ClientOid, _token: &str| Ok(fc.lock().unwrap().clone()));
    repo.expect_register().returning(move |_registration| {
        Ok(ClientOid::from_uuid(
            Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
        ))
    });
    let d = deleted.clone();
    repo.expect_delete_registration_by_oid()
        .returning(move |client_oid: ClientOid| {
            d.lock().unwrap().push(client_oid);
            Ok(())
        });
    let repo = Arc::new(repo);
    let service = registration_service_with(registration_settings(true), repo.clone());

    service
        .delete(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
        )
        .await
        .unwrap();

    assert_eq!(deleted.lock().unwrap().as_slice(), &[client_oid]);
}

#[tokio::test]
async fn delete_rejects_built_in_client() {
    let client_oid =
        ClientOid::from_uuid(Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap());
    let found_client = registered_client_with_built_in(client_oid, true);
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .return_once(move |_client_oid: ClientOid, _token: &str| Ok(Some(found_client)));
    repo.expect_delete_registration_by_oid().never();
    let service = registration_service_with(registration_settings(true), Arc::new(repo));

    let error = service
        .delete(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25011);
}

#[tokio::test]
async fn register_allows_public_client_none_auth() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                token_endpoint_auth_method: Some("none".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert!(response.client_secret.is_none());
    assert!(
        captured
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .metadata
            .settings
            .allow_public_client_flow
    );
    assert_eq!(response.token_endpoint_auth_method.as_deref(), Some("none"));
    let registration = captured.lock().unwrap().clone().unwrap();
    assert!(!registration.client.built_in);
    assert!(new_secrets(&registration.credentials).is_empty());
    assert_eq!(
        registration.metadata.token_endpoint_auth_methods,
        Some(vec![TokenEndpointAuthMethod::None])
    );
}

#[cfg(feature = "allow-none-alg")]
#[tokio::test]
async fn register_allows_none_id_token_algorithm_with_feature() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                id_token_signed_response_alg: Some("none".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.id_token_signed_response_alg.as_deref(),
        Some("none")
    );
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn register_rejects_none_id_token_signing_alg() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo.clone());

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                id_token_signed_response_alg: Some("none".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25007);
    assert!(captured.lock().unwrap().is_none());
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn register_rejects_none_in_other_client_algorithm_metadata() {
    for request in [
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            userinfo_signed_response_alg: Some("none".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            token_endpoint_auth_signing_alg: Some("none".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
        DynamicClientRegistrationRequest {
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
            id_token_encrypted_response_alg: Some("none".to_owned()),
            ..DynamicClientRegistrationRequest::default()
        },
    ] {
        let captured = Arc::new(Mutex::new(None));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
        let service = registration_service_with(registration_settings(true), repo);

        let error = service.register(request, &issuer()).await.unwrap_err();

        assert_eq!(error.code(), 25007);
        assert!(captured.lock().unwrap().is_none());
    }
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn register_rejects_jwk_with_none_algorithm() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);
    let jwk = from_value(json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "none",
        "kid": "bad-key",
        "n": "test",
        "e": "AQAB"
    }))
    .unwrap();

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                jwks: Some(DynamicClientJwks { keys: vec![jwk] }),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
    assert!(captured.lock().unwrap().is_none());
}

#[cfg(feature = "allow-none-alg")]
#[tokio::test]
async fn register_allows_none_request_object_signing_algorithm() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                request_object_signing_alg: Some("none".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.request_object_signing_alg.as_deref(), Some("none"));
}

#[cfg(not(feature = "allow-none-alg"))]
#[tokio::test]
async fn register_rejects_none_request_object_signing_algorithm() {
    let captured = Arc::new(Mutex::new(None));
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let repo = Arc::new(capturing_registration_repo(captured.clone(), deleted));
    let service = registration_service_with(registration_settings(true), repo);

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                request_object_signing_alg: Some("none".to_owned()),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25007);
    assert!(captured.lock().unwrap().is_none());
}

#[test]
fn sector_identifier_uris_must_include_registered_redirects() {
    let sector_redirect_uris = vec!["https://rp.example.com/allowed-callback".to_owned()];
    let redirect_uris = vec!["https://rp.example.com/callback".to_owned()];

    assert!(!sector_redirect_uris_include_registered_redirects(
        &sector_redirect_uris,
        &redirect_uris
    ));
}

fn registration_service() -> (
    DynamicClientRegistrationService,
    UnboundedReceiver<OpenIdConnectClientRegistration>,
) {
    let (sender, receiver) = unbounded_channel();
    let mut repo = MockClientRepository::new();
    repo.expect_register()
        .returning(move |registration: OpenIdConnectClientRegistration| {
            let _ = sender.send(registration);
            Ok(ClientOid::from_uuid(
                Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            ))
        });

    (
        registration_service_with(registration_settings(true), Arc::new(repo)),
        receiver,
    )
}

#[tokio::test]
async fn register_defaults_to_code_response_and_authorization_code_grant() {
    let (service, mut captured) = registration_service();

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.response_types, Some(vec!["code".to_owned()]));
    assert_eq!(
        response.grant_types,
        Some(vec!["authorization_code".to_owned()])
    );

    let stored = captured.try_recv().unwrap();
    assert_eq!(
        stored.metadata.response_types,
        Some(vec![ResponseType::Code])
    );
    assert_eq!(
        stored.metadata.grant_types,
        Some(vec![GrantType::AuthorizationCode])
    );
}

#[tokio::test]
async fn register_keeps_an_explicitly_empty_grant_list_as_no_grants() {
    let (service, mut captured) = registration_service();

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                response_types: Some(vec![]),
                grant_types: Some(vec![]),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.grant_types, Some(vec![]));

    let stored = captured.try_recv().unwrap();
    assert_eq!(stored.metadata.grant_types, Some(vec![]));
}

#[tokio::test]
async fn register_rejects_response_type_without_its_grant() {
    let (service, _captured) = registration_service();

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                response_types: Some(vec!["id_token".to_owned()]),
                grant_types: Some(vec!["authorization_code".to_owned()]),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
}

#[tokio::test]
async fn register_rejects_hybrid_response_type_without_implicit_grant() {
    let (service, _captured) = registration_service();

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
                response_types: Some(vec!["code id_token".to_owned()]),
                grant_types: Some(vec!["authorization_code".to_owned()]),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25009);
}

#[tokio::test]
async fn register_allows_device_only_client_without_redirect_uris() {
    let (service, mut captured) = registration_service();

    let response = service
        .register(
            DynamicClientRegistrationRequest {
                redirect_uris: vec![],
                response_types: Some(vec![]),
                grant_types: Some(vec![
                    "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
                ]),
                ..DynamicClientRegistrationRequest::default()
            },
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.grant_types,
        Some(vec![
            "urn:ietf:params:oauth:grant-type:device_code".to_owned()
        ])
    );

    let stored = captured.try_recv().unwrap();
    assert_eq!(
        stored.metadata.grant_types,
        Some(vec![GrantType::DeviceCode])
    );
}

#[tokio::test]
async fn register_client_credentials_requires_confidential_authentication() {
    let (service, mut captured) = registration_service();
    let request = DynamicClientRegistrationRequest {
        redirect_uris: vec![],
        response_types: Some(vec![]),
        grant_types: Some(vec!["client_credentials".to_owned()]),
        ..DynamicClientRegistrationRequest::default()
    };
    let response = service.register(request.clone(), &issuer()).await.unwrap();
    assert_eq!(
        response.grant_types,
        Some(vec!["client_credentials".to_owned()])
    );
    assert_eq!(
        captured.try_recv().unwrap().metadata.response_types,
        Some(vec![])
    );

    let error = service
        .register(
            DynamicClientRegistrationRequest {
                token_endpoint_auth_method: Some("none".to_owned()),
                ..request
            },
            &issuer(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), 25009);
}
#[tokio::test]
async fn update_replaces_metadata_preserves_identity_and_rejects_managed_fields() {
    let client_oid = ClientOid::generate();
    let old_secret = ClientCredentialOid::generate();
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, token| {
            assert_eq!(oid, client_oid);
            assert_eq!(token, "registration-token");
            Ok(Some(registered_client(client_oid)))
        });
    repo.expect_update_registration()
        .times(1)
        .returning(move |registration, token, secret| {
            assert_eq!(registration.client.oid, client_oid);
            assert_eq!(registration.registration_access_token, token);
            assert_eq!(secret, Some(old_secret));
            assert_eq!(registration.client.name, "Updated Client");
            assert_eq!(
                registration.platforms[0].redirect_uris,
                vec!["https://rp.example.com/new"]
            );
            assert!(registration.metadata.logo_uri.is_none());
            assert!(registration.metadata.contacts.is_none());
            assert!(
                registration
                    .metadata
                    .settings
                    .require_pushed_authorization_requests
            );
            Ok(())
        });
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |oid, _| {
            Ok(vec![active_client_secret(
                old_secret,
                oid,
                "old-secret",
                Timestamp::now() + SignedDuration::from_hours(24),
            )])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));
    let request = from_value::<DynamicClientUpdateRequest>(json!({
        "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()), "client_secret": "old-secret",
        "client_name": "Updated Client", "redirect_uris": ["https://rp.example.com/new"],
        "require_pushed_authorization_requests": true
    }))
    .unwrap();
    let response = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            request,
            &issuer(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.client_id,
        identity_domain::protocol::identifier::client_id(client_oid.as_uuid())
    );
    assert_eq!(response.require_pushed_authorization_requests, Some(true));
    assert_eq!(
        response.registration_access_token.as_deref(),
        Some("registration-token")
    );
    for field in [
        "registration_access_token",
        "registration_client_uri",
        "client_secret_expires_at",
        "client_id_issued_at",
    ] {
        let mut body = json!({"client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()), "redirect_uris": ["https://rp.example.com/new"]});
        body[field] = Value::Null;
        let request = from_value(body).unwrap();
        assert_eq!(
            service
                .update(
                    &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                    "registration-token",
                    request,
                    &issuer()
                )
                .await
                .unwrap_err()
                .code(),
            25009
        );
    }
    let request = from_value(
        json!({"client_id": identity_domain::protocol::identifier::client_id(Uuid::new_v4())}),
    )
    .unwrap();
    assert_eq!(
        service
            .update(
                &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "registration-token",
                request,
                &issuer()
            )
            .await
            .unwrap_err()
            .code(),
        25009
    );
}

#[tokio::test]
async fn update_preserves_delegated_api_scopes_and_rejects_client_credentials_escalation() {
    let client_oid = ClientOid::generate();
    let delegated_secret = ClientCredentialOid::generate();
    let mut metadata = registered_metadata();
    metadata.grant_types = Some(vec![GrantType::AuthorizationCode]);
    let existing = OpenIdConnectClient::new(
        Client {
            oid: client_oid,
            protocol: ClientProtocol::OpenIdConnect,
            name: "Delegated Client".to_owned(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version: Uuid::nil(),
            created_at: Timestamp::now(),
            updated_at: None,
        },
        metadata,
        vec![OpenIdConnectClientPlatform {
            platform: OpenIdConnectClientPlatformType::Web,
            redirect_uris: vec!["https://rp.example.com/callback".to_owned()],
        }],
        vec!["openid".to_owned(), "orders.read".to_owned()],
    )
    .unwrap();
    let captured = Arc::new(Mutex::new(None));
    let mut repo = MockClientRepository::new();
    let existing_for_find = existing.clone();
    repo.expect_find_by_registration_access_token()
        .returning(move |_, _| Ok(Some(existing_for_find.clone())));
    let c = captured.clone();
    repo.expect_update_registration().returning(
        move |registration: OpenIdConnectClientRegistration, _, _| {
            *c.lock().unwrap() = Some(registration);
            Ok(())
        },
    );
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .withf(move |oid, type_| *oid == client_oid && type_ == &ClientCredentialType::ClientSecret)
        .times(1)
        .returning(move |oid, _| {
            Ok(vec![active_client_secret(
                delegated_secret,
                oid,
                "existing-delegated-secret",
                Timestamp::now() + SignedDuration::from_hours(24 * 30),
            )])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));
    let request = from_value::<DynamicClientUpdateRequest>(json!({
        "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
        "client_name": "Renamed Delegated Client",
        "redirect_uris": ["https://rp.example.com/callback"],
        "scope": "openid orders.read",
        "grant_types": ["authorization_code", "client_credentials"]
    }))
    .unwrap();
    let error = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            request,
            &issuer(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), 25009);
    assert!(captured.lock().unwrap().is_none());

    let request = from_value::<DynamicClientUpdateRequest>(json!({
        "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
        "client_name": "Renamed Delegated Client",
        "redirect_uris": ["https://rp.example.com/callback"]
    }))
    .unwrap();
    let response = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            request,
            &issuer(),
        )
        .await
        .unwrap();
    let captured = captured.lock().unwrap();
    let registration = captured.as_ref().unwrap();
    assert_eq!(registration.assigned_scopes, ["openid", "orders.read"]);
    assert_eq!(kept(&registration.credentials), vec![delegated_secret]);
    assert!(new_secrets(&registration.credentials).is_empty());
    assert_eq!(
        response.client_secret.as_deref(),
        Some("existing-delegated-secret")
    );
}

#[tokio::test]
async fn update_keeps_secret_material_and_real_expiry_when_auth_method_is_unchanged() {
    let client_oid = ClientOid::generate();
    let old_secret = ClientCredentialOid::generate();
    let expires_at = Timestamp::now() + SignedDuration::from_hours(24 * 30);
    let expected_expiry = expires_at.as_second();
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, token| {
            assert_eq!(oid, client_oid);
            assert_eq!(token, "registration-token");
            Ok(Some(registered_client_with_auth_method(
                oid,
                TokenEndpointAuthMethod::ClientSecretBasic,
            )))
        });
    repo.expect_update_registration().times(1).returning(
        move |registration, token, current_secret| {
            assert_eq!(token, "registration-token");
            assert_eq!(current_secret, Some(old_secret));
            assert_eq!(kept(&registration.credentials), vec![old_secret]);
            assert!(new_secrets(&registration.credentials).is_empty());
            assert_eq!(registration.client.name, "Renamed Client");
            Ok(())
        },
    );
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .withf(move |oid, type_| *oid == client_oid && type_ == &ClientCredentialType::ClientSecret)
        .times(1)
        .returning(move |oid, _| {
            Ok(vec![active_client_secret(
                old_secret,
                oid,
                "old-secret",
                expires_at.to_owned(),
            )])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));

    let response = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            from_value(json!({
                "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "client_secret": "old-secret",
                "client_name": "Renamed Client",
                "redirect_uris": ["https://rp.example.com/callback"],
                "token_endpoint_auth_method": "client_secret_basic"
            }))
            .unwrap(),
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.client_secret.as_deref(), Some("old-secret"));
    assert_eq!(response.client_secret_expires_at, Some(expected_expiry));
}

#[tokio::test]
async fn update_without_current_secret_keeps_the_newest_active_secret() {
    let client_oid = ClientOid::generate();
    let newest = ClientCredentialOid::generate();
    let older = ClientCredentialOid::generate();
    let expires_at = Timestamp::now() + SignedDuration::from_hours(24 * 30);
    let expected_expiry = expires_at.as_second();
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, _| {
            Ok(Some(registered_client_with_auth_method(
                oid,
                TokenEndpointAuthMethod::ClientSecretPost,
            )))
        });
    repo.expect_update_registration()
        .times(1)
        .returning(move |registration, _, current_secret| {
            assert!(current_secret.is_none());
            assert_eq!(kept(&registration.credentials), vec![newest]);
            assert!(new_secrets(&registration.credentials).is_empty());
            Ok(())
        });
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |oid, _| {
            Ok(vec![
                active_client_secret(newest, oid, "newest-secret", expires_at),
                active_client_secret(older, oid, "older-secret", expires_at),
            ])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));

    let response = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            from_value(json!({
                "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "client_name": "Renamed Client",
                "redirect_uris": ["https://rp.example.com/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            }))
            .unwrap(),
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.client_secret.as_deref(), Some("newest-secret"));
    assert_eq!(response.client_secret_expires_at, Some(expected_expiry));
}

#[tokio::test]
async fn update_keeps_the_presented_secret_when_it_is_not_the_newest() {
    let client_oid = ClientOid::generate();
    let newest = ClientCredentialOid::generate();
    let older = ClientCredentialOid::generate();
    let expires_at = Timestamp::now() + SignedDuration::from_hours(24 * 30);
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, _| {
            Ok(Some(registered_client_with_auth_method(
                oid,
                TokenEndpointAuthMethod::ClientSecretPost,
            )))
        });
    repo.expect_update_registration()
        .times(1)
        .returning(move |registration, _, current_secret| {
            assert_eq!(current_secret, Some(older));
            assert_eq!(kept(&registration.credentials), vec![older]);
            Ok(())
        });
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |oid, _| {
            Ok(vec![
                active_client_secret(newest, oid, "newest-secret", expires_at),
                active_client_secret(older, oid, "older-secret", expires_at),
            ])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));

    let response = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            from_value(json!({
                "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "client_secret": "older-secret",
                "client_name": "Renamed Client",
                "redirect_uris": ["https://rp.example.com/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            }))
            .unwrap(),
            &issuer(),
        )
        .await
        .unwrap();

    assert_eq!(response.client_secret.as_deref(), Some("older-secret"));
}

#[tokio::test]
async fn update_with_a_wrong_current_secret_is_rejected_before_any_write() {
    let client_oid = ClientOid::generate();
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, _| {
            Ok(Some(registered_client_with_auth_method(
                oid,
                TokenEndpointAuthMethod::ClientSecretPost,
            )))
        });
    repo.expect_update_registration().never();
    let mut credential_repo = MockClientCredentialRepository::new();
    credential_repo
        .expect_find_active_by_client_oid_and_type()
        .returning(move |oid, _| {
            Ok(vec![active_client_secret(
                ClientCredentialOid::generate(),
                oid,
                "old-secret",
                Timestamp::now() + SignedDuration::from_hours(24 * 30),
            )])
        });
    let service = registration_service_with(registration_settings(true), Arc::new(repo))
        .with_credential_repository(Arc::new(credential_repo));

    let error = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            from_value(json!({
                "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "client_secret": "wrong-secret",
                "client_name": "Renamed Client",
                "redirect_uris": ["https://rp.example.com/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            }))
            .unwrap(),
            &issuer(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), 25009);
}

fn jwks_credential(
    jwks_uri: &str,
    last_updated: Timestamp,
    expires_at: Timestamp,
    kid: &str,
) -> ClientCredentialData {
    let jwk: PublicJwk = from_value::<crate::key::jwk_wire::PublicJwkWire>(json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": "test-modulus",
        "e": "AQAB"
    }))
    .unwrap()
    .into();
    ClientCredentialData::ClientJsonWebKeySet {
        jwks_uri: Url::parse(jwks_uri).unwrap(),
        last_updated,
        expires_at,
        public_keys: vec![format!("pem:{kid}")],
        jwks: vec![jwk],
    }
}

#[test]
fn unchanged_jwks_uri_and_material_preserve_active_credential_data() {
    let previous_updated = Timestamp::now() - SignedDuration::from_hours(2);
    let previous_expires = Timestamp::now() - SignedDuration::from_hours(1);
    let active = jwks_credential(
        "https://rp.example.com/jwks.json",
        previous_updated,
        previous_expires,
        "key-1",
    );
    let prepared = jwks_credential(
        "https://rp.example.com/jwks.json",
        Timestamp::now(),
        Timestamp::now() + SignedDuration::from_hours(1),
        "key-1",
    );
    assert_ne!(prepared, active);

    let selected = choose_effective_jwks(prepared, Some(&active));
    assert_eq!(selected, active);
    let ClientCredentialData::ClientJsonWebKeySet {
        last_updated,
        expires_at,
        ..
    } = selected
    else {
        panic!("expected a client JWKS credential");
    };
    assert_eq!(last_updated, previous_updated);
    assert_eq!(expires_at, previous_expires);
}

#[test]
fn changed_jwks_uri_or_material_keeps_prepared_credentials() {
    let previous_updated = Timestamp::now() - SignedDuration::from_hours(2);
    let previous_expires = Timestamp::now() - SignedDuration::from_hours(1);
    let active = jwks_credential(
        "https://rp.example.com/jwks.json",
        previous_updated,
        previous_expires,
        "key-1",
    );

    let changed_keys = jwks_credential(
        "https://rp.example.com/jwks.json",
        Timestamp::now(),
        Timestamp::now() + SignedDuration::from_hours(1),
        "key-2",
    );
    let selected = choose_effective_jwks(changed_keys.clone(), Some(&active));
    assert_eq!(selected, changed_keys);
    assert_ne!(selected, active);

    let changed_uri = jwks_credential(
        "https://rp.example.com/new-jwks.json",
        Timestamp::now(),
        Timestamp::now() + SignedDuration::from_hours(1),
        "key-1",
    );
    let selected = choose_effective_jwks(changed_uri.clone(), Some(&active));
    assert_eq!(selected, changed_uri);
    assert_ne!(selected, active);
}

#[tokio::test]
async fn update_fails_closed_when_existing_secret_material_cannot_be_identified() {
    let client_oid = ClientOid::generate();
    let mut repo = MockClientRepository::new();
    repo.expect_find_by_registration_access_token()
        .returning(move |oid, _| {
            Ok(Some(registered_client_with_auth_method(
                oid,
                TokenEndpointAuthMethod::ClientSecretBasic,
            )))
        });
    repo.expect_update_registration().never();
    let service = registration_service_with(registration_settings(true), Arc::new(repo));

    let error = service
        .update(
            &identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
            "registration-token",
            from_value(json!({
                "client_id": identity_domain::protocol::identifier::client_id(client_oid.as_uuid()),
                "client_name": "Renamed Client",
                "redirect_uris": ["https://rp.example.com/callback"],
                "token_endpoint_auth_method": "client_secret_basic"
            }))
            .unwrap(),
            &issuer(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.code(), 25006);
}

#[tokio::test]
async fn registration_rejects_unsafe_or_non_https_backchannel_logout_uri() {
    for uri in [
        "http://rp.example.com/backchannel_logout",
        "https://127.0.0.1/backchannel_logout",
        "https://[::ffff:127.0.0.1]/backchannel_logout",
        "https://localhost/backchannel_logout",
        "https://rp.example.com/backchannel_logout#frag",
    ] {
        let mut repo = MockClientRepository::new();
        repo.expect_register().never();
        let service = registration_service_with(registration_settings(true), Arc::new(repo));
        let request = from_value(json!({
            "redirect_uris": ["https://rp.example.com/callback"],
            "backchannel_logout_uri": uri
        }))
        .unwrap();
        let error = service.register(request, &issuer()).await.unwrap_err();
        assert_eq!(error.code(), 25009, "{uri} should be rejected");
    }
}

#[tokio::test]
async fn registration_bounds_redirect_uris_and_restricts_post_logout_targets() {
    let callback = "https://rp.example.com/callback".to_owned();
    let long = format!("https://rp.example.com/{}", "a".repeat(2_048));
    for (redirect_uris, post_logout) in [
        (vec![long.clone()], None),
        (vec![callback.clone(); 21], None),
        (vec![callback.clone()], Some(vec![long.as_str()])),
        (vec![callback.clone()], Some(vec!["javascript:alert(1)"])),
        (vec![callback.clone()], Some(vec!["http://rp.example.com/"])),
    ] {
        let captured = Arc::new(Mutex::new(None));
        let repo = Arc::new(capturing_registration_repo(
            captured.clone(),
            Arc::new(Mutex::new(Vec::new())),
        ));
        let service = registration_service_with(registration_settings(true), repo);
        let result = service
            .register(
                DynamicClientRegistrationRequest {
                    redirect_uris,
                    post_logout_redirect_uris: post_logout.map(|uris| {
                        uris.into_iter()
                            .map(|uri| Url::parse(uri).unwrap())
                            .collect()
                    }),
                    ..DynamicClientRegistrationRequest::default()
                },
                &issuer(),
            )
            .await;
        assert!(result.is_err());
        assert!(captured.lock().unwrap().is_none());
    }
}
