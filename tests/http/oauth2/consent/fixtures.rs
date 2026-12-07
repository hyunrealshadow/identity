use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use identity_application::setting::{DeviceAuthorizationSettings, PasswordSettings};
use identity_domain::{
    authentication::{LoginStatus, SessionOid, SessionStatus},
    client_authorization::{
        AuthorizationInteractionState, ClientAuthorizationType, ConsentState,
        DeviceAuthorizationRequestData, DeviceRequestStatus, SelectionSource,
        StoredAuthorizationRequest,
    },
    key::{
        KeyData, KeyType,
        material::{SymmetricKeyAlgorithm, SymmetricKeyData},
    },
    openid_connect::{AuthorizationRequestData, OpenIdConnectClientSettings},
};
use identity_infrastructure::{
    AppContext, AppLifecycle, AppResources, AppState,
    config::{
        AppConfig, AppEnvironment, DatabaseConfig, HealthChecksConfig, HealthConfig, LoggerConfig,
        ServerConfig, SettingsConfig,
    },
    i18n::build_i18n,
    settings::AppRuntimeSettings,
    templates::build_tera,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{DatabaseBackend, DatabaseConnection, MockDatabase, MockExecResult, Value};
use serde_json::{json, to_value};
use uuid::Uuid;

use crate::infrastructure::database::entity::{
    client, client_authorization, client_openid_connect,
    client_openid_connect_platform::Model as ClientOpenidConnectPlatformModel, key, login,
    scope::Model, session, setting, user,
};

/// The user code of the queued device request, as the verification page
/// receives it.
pub(super) const DEVICE_USER_CODE: &str = "WDJB-MJHT";

/// The same code as the request stores it for lookups.
const DEVICE_USER_CODE_NORMALIZED: &str = "WDJBMJHT";

/// Which interaction the queued request-time rows answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueuedInteraction {
    /// The browser consent flow, addressed by a protected `login_id`.
    Authorization,
    /// The verification page of a pending device request.
    DeviceRequest,
    /// A device decision on top of that page.
    DeviceDecision,
    /// A verification attempt whose user code matches no request.
    UnknownUserCode,
}

pub(super) fn consent_test_config() -> AppConfig {
    AppConfig {
        internal: Default::default(),
        logger: LoggerConfig::default(),
        server: ServerConfig::default(),
        database: DatabaseConfig::default(),
        health: HealthConfig::default(),
        graphql: Default::default(),
        console: Default::default(),
        observability: Default::default(),
        openid_connect: Default::default(),
        settings: SettingsConfig::default(),
        install: Default::default(),
    }
}

pub(crate) async fn consent_test_state() -> (AppState, String, Uuid) {
    let (state, login_id, session_oid, _db) = consent_test_state_with_db().await;
    (state, login_id, session_oid)
}

pub(super) async fn consent_test_state_with_db() -> (AppState, String, Uuid, DatabaseConnection) {
    consent_test_state_for(QueuedInteraction::Authorization, "openid profile").await
}

pub(super) async fn consent_test_state_with_scope(scope: &str) -> (AppState, String, Uuid) {
    let (state, login_id, session_oid, _db) =
        consent_test_state_for(QueuedInteraction::Authorization, scope).await;
    (state, login_id, session_oid)
}

/// State whose queued rows answer the verification page of [`DEVICE_USER_CODE`].
pub(super) async fn device_verification_test_state() -> (AppState, String, Uuid) {
    let (state, login_id, session_oid, _db) =
        consent_test_state_for(QueuedInteraction::DeviceRequest, "openid profile").await;
    (state, login_id, session_oid)
}

/// State whose queued rows answer that page and then a decision on it.
pub(super) async fn device_decision_test_state_with_db()
-> (AppState, String, Uuid, DatabaseConnection) {
    consent_test_state_for(QueuedInteraction::DeviceDecision, "openid profile").await
}

/// State whose queued rows report that no request carries the entered code.
pub(super) async fn unknown_user_code_test_state() -> (AppState, String, Uuid) {
    let (state, login_id, session_oid, _db) =
        consent_test_state_for(QueuedInteraction::UnknownUserCode, "openid profile").await;
    (state, login_id, session_oid)
}

async fn consent_test_state_for(
    interaction: QueuedInteraction,
    scope: &str,
) -> (AppState, String, Uuid, DatabaseConnection) {
    let now = Timestamp::now();
    let client_oid = Uuid::new_v4();
    let authorization_oid = Uuid::new_v4();
    let login_oid = Uuid::new_v4();
    let session_oid = Uuid::new_v4();
    let user_oid = Uuid::new_v4();
    let symmetric_key_oid = Uuid::from_u128(0x4242_4242_4242_4242_4242_4242_4242_4242);

    let password_setting = setting::Model {
        id: 1,
        oid: Uuid::new_v4(),
        key: "auth.password.hash_options".to_owned(),
        value: to_value(PasswordSettings::default().hash_options).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let installation_initialized_setting = setting::Model {
        id: 2,
        oid: Uuid::new_v4(),
        key: "app.installation.initialized".to_owned(),
        value: to_value(true).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let domain_setting = setting::Model {
        id: 3,
        oid: Uuid::new_v4(),
        key: "app.domain".to_owned(),
        value: to_value("identity.example.com").unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let installation_initialized_at_setting = setting::Model {
        id: 6,
        oid: Uuid::new_v4(),
        key: "app.installation.initialized_at".to_owned(),
        value: to_value(now).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let dynamic_registration_setting = setting::Model {
        id: 7,
        oid: Uuid::new_v4(),
        key: "openid_connect.dynamic_registration.enabled".to_owned(),
        value: to_value(false).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let login_domain_setting = setting::Model {
        id: 12,
        oid: Uuid::new_v4(),
        key: "app.login_domain".to_owned(),
        value: to_value(Some("https://ui.example.com".to_owned())).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let device_authorization_setting = setting::Model {
        id: 10,
        oid: Uuid::new_v4(),
        key: "openid_connect.device_authorization.polling_interval_seconds".to_owned(),
        value: to_value(DeviceAuthorizationSettings::default().polling_interval_seconds).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };

    let active_user = user::Model {
        id: 7,
        oid: user_oid,
        version: Uuid::new_v4(),
        name: "Ada Lovelace".to_owned(),
        name_normalized: "ada lovelace".to_owned(),
        email: "ada@example.com".to_owned(),
        email_normalized: "ada@example.com".to_owned(),
        email_verified: true,
        phone_number: None,
        phone_number_verified: None,
        nickname: None,
        given_name: None,
        family_name: None,
        middle_name: None,
        profile: None,
        picture: None,
        website: None,
        gender: None,
        birthdate: None,
        zone_info: None,
        locale: None,
        preferences: json!({}),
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
        required_actions: serde_json::json!([]),
        created_at: now.into(),
        updated_at: None,
    };
    let active_session = session::Model {
        id: 11,
        oid: session_oid,
        user_id: active_user.id,
        status: SessionStatus::ACTIVE.to_string(),
        acr: None,
        acr_expires_at: None,
        amr: json!([]),
        device_name: None,
        device_type: None,
        os_name: None,
        os_version: None,
        browser_name: None,
        browser_version: None,
        user_agent: None,
        ip_address: None,
        country: None,
        city: None,
        last_active_at: now.into(),
        authenticated_at: Some(now.into()),
        expires_at: (now + SignedDuration::from_hours(24 * 7)).into(),
        revoked_at: None,
        created_at: now.into(),
        updated_at: None,
    };
    let client_model = client::Model {
        version: Uuid::new_v4(),
        id: 17,
        oid: client_oid,
        protocol: "openid_connect".to_owned(),
        name: "Conformance RP".to_owned(),
        names: None,
        description: Some("OIDC relying party".to_owned()),
        descriptions: None,
        built_in: false,
        enabled: true,
        created_at: now.into(),
        updated_at: None,
    };
    let authorization_request = StoredAuthorizationRequest {
        request: AuthorizationRequestData {
            resources: Vec::new(),
            response_type: "code".parse().unwrap(),
            response_mode: None,
            client_id: client_oid.to_string(),
            redirect_uri: "https://client.example.com/callback".to_owned(),
            redirect_uri_was_supplied: true,
            scope: scope.to_owned(),
            state: "state-123".to_owned(),
            nonce: None,
            prompt: None,
            max_age: None,
            login_hint: None,
            code_challenge: None,
            code_challenge_method: None,
            acr_values: None,
            claims: None,
            ui_locales: None,
        },
        interaction: AuthorizationInteractionState {
            selected_session_oid: Some(SessionOid::from_uuid(session_oid)),
            selected_protected_session_id: None,
            selected_user_oid: Some(user_oid.to_string()),
            selection_source: Some(SelectionSource::FreshLogin),
            consent_state: ConsentState::Pending,
            consent_decided_at: None,
        },
    };
    let authorization_model = client_authorization::Model {
        id: 23,
        oid: authorization_oid,
        client_id: client_model.id,
        r#type: ClientAuthorizationType::AuthorizationRequest.to_string(),
        data: to_value(authorization_request).unwrap(),
        expires_at: (now + SignedDuration::from_mins(10)).into(),
        completed_at: None,
        revoked_at: None,
        expired: false,
        created_at: now.into(),
        updated_at: Some(now.into()),
    };
    let login_model = login::Model {
        id: 29,
        oid: login_oid,
        client_id: client_model.id,
        client_authorization_id: authorization_model.id,
        session_id: Some(active_session.id),
        user_id: None,
        submitted_identifier: None,
        status: LoginStatus::CREATED.to_string(),
        failure_reason: None,
        failed_attempts: 0,
        acr: None,
        requested_acr_values: serde_json::json!([]),
        amr: serde_json::json!([]),
        created_at: now.into(),
        expires_at: (now + SignedDuration::from_mins(5)).into(),
        updated_at: None,
    };
    let device_request_model = client_authorization::Model {
        id: 41,
        oid: Uuid::new_v4(),
        client_id: client_model.id,
        r#type: ClientAuthorizationType::DeviceAuthorizationRequest.to_string(),
        data: to_value(DeviceAuthorizationRequestData {
            resources: Vec::new(),
            scope: scope.to_owned(),
            device_code_digest: "device-code-digest".to_owned(),
            claimed_login_oid: None,
            user_code: DEVICE_USER_CODE_NORMALIZED.to_owned(),
            user_code_display: DEVICE_USER_CODE.to_owned(),
            interval_seconds: 5,
            slow_down_seconds: 0,
            last_polled_at: None,
            status: DeviceRequestStatus::Pending,
            approval: None,
            denied_by_user_oid: None,
            decided_at: None,
            device_authorization_oid: None,
            client_authentication_mode: None,
        })
        .unwrap(),
        expires_at: (now + SignedDuration::from_mins(10)).into(),
        completed_at: None,
        revoked_at: None,
        expired: false,
        created_at: now.into(),
        updated_at: None,
    };
    let oidc_metadata_model = client_openid_connect::Model {
        id: 31,
        client_id: client_model.id,
        post_logout_redirect_uris: None,
        frontchannel_logout_uri: None,
        frontchannel_logout_session_required: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: None,
        response_types: None,
        grant_types: None,
        contacts: None,
        logo_uri: None,
        client_uri: Some("https://client.example.com".to_owned()),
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
        settings: to_value(OpenIdConnectClientSettings::default()).unwrap(),
        created_at: now.into(),
        updated_at: None,
    };
    let symmetric_key = key::Model {
        id: 37,
        oid: symmetric_key_oid,
        r#type: KeyType::Symmetric.to_string(),
        data: to_value(KeyData::Symmetric(SymmetricKeyData {
            key: STANDARD.encode([0x42u8; 32]),
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        }))
        .unwrap(),
        expires_at: (now + SignedDuration::from_hours(1)).into(),
        revoked_at: None,
        rotated_from_oid: None,
        rotated_at: None,
        created_at: now.into(),
        updated_at: None,
    };

    let openid_scope_row =
        BTreeMap::from([("code".to_owned(), Value::String(Some("openid".to_owned())))]);
    let scope_descriptions = scope
        .split_whitespace()
        .filter(|name| *name != "unknown_scope")
        .enumerate()
        .map(|(index, name)| Model {
            id: index as i64,
            oid: Uuid::new_v4(),
            resource_id: None,
            enabled: true,
            code: name.to_owned(),
            name: format!("Configured {name}"),
            names: json!({"en-US": format!("Configured {name}")}),
            description: format!("Database description for {name}"),
            descriptions: json!({"zh-CN": format!("数据库描述 {name}")}),
            built_in: true,
            version: Uuid::new_v4(),
            created_at: now.into(),
            updated_at: None,
        })
        .collect::<Vec<_>>();

    let queued = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([[
            installation_initialized_setting,
            domain_setting,
            installation_initialized_at_setting,
            password_setting,
            dynamic_registration_setting,
            login_domain_setting,
            device_authorization_setting,
        ]])
        .append_query_results([Vec::<setting::Model>::new()])
        .append_query_results([[symmetric_key.clone()]])
        .append_query_results([[symmetric_key]]);

    // The rows below answer the request under test, in the order that
    // interaction reads them.
    let db = match interaction {
        QueuedInteraction::Authorization => queued
            .append_query_results([[login_model.clone()]])
            .append_query_results([[client_model.clone()]])
            .append_query_results([[authorization_model.clone()]])
            .append_query_results([[active_session.clone()]])
            .append_query_results([Vec::<(client_authorization::Model, client::Model)>::new()])
            .append_query_results([[login_model.clone()]])
            .append_query_results([[client_model.clone()]])
            .append_query_results([[authorization_model.clone()]])
            .append_query_results([[active_session.clone()]])
            .append_query_results([[(authorization_model.clone(), client_model.clone())]])
            .append_query_results([[(client_model.clone(), oidc_metadata_model.clone())]])
            .append_query_results([Vec::<ClientOpenidConnectPlatformModel>::new()])
            .append_query_results([[openid_scope_row.clone()]])
            .append_query_results([[(active_session.clone(), active_user.clone())]])
            .append_query_results([[openid_scope_row.clone()]])
            .append_query_results([scope_descriptions.clone()])
            .append_query_results([[login_model.clone()]])
            .append_query_results([[client_model.clone()]])
            .append_query_results([[authorization_model.clone()]])
            .append_query_results([[active_session.clone()]])
            .append_query_results([Vec::<(client_authorization::Model, client::Model)>::new()])
            .append_query_results([[login_model.clone()]])
            .append_query_results([[client_model.clone()]])
            .append_query_results([[authorization_model.clone()]])
            .append_query_results([[active_session.clone()]])
            .append_query_results([[(authorization_model.clone(), client_model.clone())]])
            .append_query_results([[(client_model.clone(), oidc_metadata_model.clone())]])
            .append_query_results([Vec::<ClientOpenidConnectPlatformModel>::new()])
            .append_query_results([[openid_scope_row.clone()]])
            .append_query_results([[(active_session.clone(), active_user.clone())]])
            .append_query_results([[login_model.clone()]])
            .append_query_results([[client_model.clone()]])
            .append_query_results([[authorization_model.clone()]])
            .append_query_results([[active_session.clone()]])
            .append_query_results([[authorization_model]])
            .append_query_results([[BTreeMap::from([(
                "id".to_owned(),
                Value::BigInt(Some(active_user.id)),
            )])]])
            .append_query_results([scope
                .split_whitespace()
                .enumerate()
                .map(|(index, _)| {
                    BTreeMap::from([(
                        "id".to_owned(),
                        Value::BigInt(Some(100 + i64::try_from(index).unwrap())),
                    )])
                })
                .collect::<Vec<_>>()])
            // PostgreSQL Insert::exec reads generated IDs with RETURNING.
            .append_query_results([scope
                .split_whitespace()
                .enumerate()
                .map(|(index, _)| {
                    BTreeMap::from([(
                        "id".to_owned(),
                        Value::BigInt(Some(700 + i64::try_from(index).unwrap())),
                    )])
                })
                .collect::<Vec<_>>()])
            // The audit record names the client the user decided for.
            .append_query_results([[BTreeMap::from([(
                "oid".to_owned(),
                Value::from(client_oid),
            )])]])
            .append_exec_results([
                // update the stored interaction
                MockExecResult {
                    last_insert_id: 0,
                    rows_affected: 1,
                },
                // transactional audit of the consent decision
                MockExecResult {
                    last_insert_id: 0,
                    rows_affected: 1,
                },
            ])
            .into_connection(),
        QueuedInteraction::DeviceRequest => queued
            // The code is read first, the browser session second: the
            // verification page resolves the code before it needs a session.
            .append_query_results([[(device_request_model, client_model.clone())]])
            // The description loads the client the request was registered for
            // and its exact assigned scopes.
            .append_query_results([[(client_model.clone(), Some(oidc_metadata_model))]])
            .append_query_results([Vec::<ClientOpenidConnectPlatformModel>::new()])
            .append_query_results([[openid_scope_row]])
            // The browser session arrives through the login transport.
            .append_query_results([[(active_session, active_user.clone())]])
            .into_connection(),
        QueuedInteraction::DeviceDecision => {
            let mut device_request_model = device_request_model;
            device_request_model.data["claimed_login_oid"] = json!(login_oid);
            let mut login_model = login_model;
            login_model.client_authorization_id = device_request_model.id;
            login_model.user_id = Some(active_user.id);
            login_model.status = LoginStatus::AUTHENTICATED.to_string();
            queued
                .append_query_results([[login_model.clone()]])
                .append_query_results([[client_model.clone()]])
                .append_query_results([[device_request_model.clone()]])
                .append_query_results([[active_user.clone()]])
                .append_query_results([[active_session.clone()]])
                .append_query_results([[(device_request_model.clone(), client_model.clone())]])
                .append_query_results([[(device_request_model.clone(), client_model.clone())]])
                .append_query_results([[(client_model.clone(), Some(oidc_metadata_model))]])
                .append_query_results([Vec::<ClientOpenidConnectPlatformModel>::new()])
                .append_query_results([[openid_scope_row.clone()]])
                .append_query_results([[(active_session.clone(), active_user.clone())]])
                .append_query_results([[openid_scope_row]])
                .append_query_results([scope_descriptions])
                .append_query_results([[login_model]])
                .append_query_results([[client_model.clone()]])
                .append_query_results([[device_request_model.clone()]])
                .append_query_results([[active_user]])
                .append_query_results([[active_session]])
                .append_query_results([[(device_request_model, client_model)]])
                .into_connection()
        }
        QueuedInteraction::UnknownUserCode => queued
            // No request carries the code, so the lookup returns nothing.
            .append_query_results([Vec::<(client_authorization::Model, client::Model)>::new()])
            .into_connection(),
    };

    let i18n = build_i18n().unwrap();
    let tera = build_tera(i18n.loader()).unwrap();
    let settings = Arc::new(AppRuntimeSettings::from_db(db.clone()).await.unwrap());
    let services = Arc::new(
        identity_boot::composition::services_from_db(db.clone(), settings.as_ref())
            .expect("services should build"),
    );

    let state = AppState::new(
        Arc::new(AppContext::new(
            AppEnvironment::Test,
            HealthChecksConfig::default(),
        )),
        Arc::new(AppResources::new(db.clone(), tera, i18n)),
        Arc::new(AppLifecycle::new()),
        settings,
        services,
    );

    let protected_login_id = state
        .services()
        .oidc_authorize()
        .encrypt_login_id(identity_domain::authentication::LoginOid::from_uuid(
            login_oid,
        ))
        .await
        .unwrap();

    (state, protected_login_id, session_oid, db)
}
