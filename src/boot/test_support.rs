//! In-memory application state for unit tests and test-support consumers.

use std::{collections::BTreeMap, sync::Arc};

use crate::composition::services_from_db;
use identity_application::{
    authentication::settings::PasswordSettings,
    openid_connect::settings::DeviceAuthorizationSettings,
};
use jiff::Timestamp;
use sea_orm::{DatabaseBackend, MockDatabase, Value};
use serde_json::to_value;
use uuid::Uuid;

use identity_infrastructure::{
    AppContext, AppLifecycle, AppResources, AppState,
    config::{self, AppEnvironment, HealthChecksConfig},
    database::entity::setting,
    database::entity::{key::Model, key_jwk::Model as KeyJwkModel},
    i18n::build_i18n,
    settings::AppRuntimeSettings,
    templates::build_tera,
};

pub async fn test_app_state_with_mock_settings() -> AppState {
    test_app_state_with_cors_origin(None).await
}

pub async fn test_app_state_with_cors_origin(cors_origin: Option<&str>) -> AppState {
    test_app_state_with_environment_and_cors_origin(AppEnvironment::Test, cors_origin).await
}

pub async fn test_app_state_with_environment(environment: config::AppEnvironment) -> AppState {
    test_app_state_with_environment_and_cors_origin(environment, None).await
}

async fn test_app_state_with_environment_and_cors_origin(
    environment: config::AppEnvironment,
    cors_origin: Option<&str>,
) -> AppState {
    let password_setting = setting::Model {
        id: 1,
        oid: Uuid::new_v4(),
        key: "auth.password.hash_options".to_owned(),
        value: to_value(PasswordSettings::default().hash_options).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let installation_initialized_setting = setting::Model {
        id: 2,
        oid: Uuid::new_v4(),
        key: "app.installation.initialized".to_owned(),
        value: to_value(true).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let domain_setting = setting::Model {
        id: 3,
        oid: Uuid::new_v4(),
        key: "app.domain".to_owned(),
        value: to_value("identity.example.com").unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let installation_initialized_at_setting = setting::Model {
        id: 6,
        oid: Uuid::new_v4(),
        key: "app.installation.initialized_at".to_owned(),
        value: to_value(Timestamp::now()).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let dynamic_registration_setting = setting::Model {
        id: 7,
        oid: Uuid::new_v4(),
        key: "openid_connect.dynamic_registration.enabled".to_owned(),
        value: to_value(false).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let device_authorization_setting = setting::Model {
        id: 10,
        oid: Uuid::new_v4(),
        key: "openid_connect.device_authorization.polling_interval_seconds".to_owned(),
        value: to_value(DeviceAuthorizationSettings::default().polling_interval_seconds).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };
    let login_domain_setting = setting::Model {
        id: 12,
        oid: Uuid::new_v4(),
        key: "app.login_domain".to_owned(),
        value: to_value(Option::<String>::None).unwrap(),
        created_at: Timestamp::now().into(),
        updated_at: None,
    };

    let cors_rows: Vec<BTreeMap<String, Value>> = cors_origin
        .into_iter()
        .map(|origin| {
            BTreeMap::from([("origin".to_owned(), Value::String(Some(origin.to_owned())))])
        })
        .collect();
    let db = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([[
            installation_initialized_setting,
            domain_setting,
            installation_initialized_at_setting,
            password_setting,
            dynamic_registration_setting,
            login_domain_setting,
            device_authorization_setting,
        ]])
        .append_query_results([cors_rows])
        .append_query_results([Vec::<Model>::new(), Vec::<Model>::new()])
        .append_query_results([Vec::<KeyJwkModel>::new(), Vec::<KeyJwkModel>::new()])
        // The email delivery settings and the secrets their row owns: none.
        .append_query_results([Vec::<KeyJwkModel>::new()])
        .append_query_results([[
            BTreeMap::from([("name".to_owned(), Value::String(Some("openid".to_owned())))]),
            BTreeMap::from([("name".to_owned(), Value::String(Some("profile".to_owned())))]),
        ]])
        .into_connection();
    let i18n = build_i18n().unwrap();
    let tera = build_tera(i18n.loader()).unwrap();
    let settings = Arc::new(
        AppRuntimeSettings::from_db(
            db.clone(),
            identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap(),
    );
    let services =
        Arc::new(services_from_db(db.clone(), settings.as_ref()).expect("services should build"));

    AppState::new(
        Arc::new(AppContext::new(environment, HealthChecksConfig::default())),
        Arc::new(AppResources::new(db, tera, i18n)),
        Arc::new(AppLifecycle::new()),
        settings,
        services,
    )
}
