//! First-install bootstrap with real settings, credentials and client registration.
mod common;
#[path = "support/login_installer.rs"]
mod login_installer;

use std::{env, sync::Arc};

use http::StatusCode;
use identity_application::{
    authentication::settings::PasswordSettings,
    setting::{AppSettings, SettingChanges},
};
use identity_infrastructure::{
    AppContext, AppLifecycle, AppResources, AppState,
    auth::workload::build_workload_authenticator,
    config::{
        AppConfig, AppEnvironment, HealthChecksConfig, SecretSourceConfig, WorkloadConfig,
        WorkloadsConfig,
    },
    database::{
        repository::setting::{read_section, write_settings},
        seed,
        seed::{console, console::ConsoleClientSeedConfig},
    },
    i18n::build_i18n,
    settings::AppRuntimeSettings,
    templates::build_tera,
};
use identity_web::router;
use salvo::test::{ResponseExt, TestClient};
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde_json::{Value, json};

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn installation_persists_same_origin_console_path_and_bootstraps_both_workloads() {
    common::isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        let console_seed = ConsoleClientSeedConfig::new(
            "https://identity.example.test", "https://identity.example.test",
            "https://identity.example.test/console/callback").unwrap();
        assert!(console::ensure_console_client(&db, &console_seed).await.is_err(),
            "startup must not provision a Console client before installation");
        // This test exercises local installation, not the external password service.
        write_settings(
            &db,
            SettingChanges::default()
                .set_section_field(
                    &PasswordSettings {
                        breached_check_enabled: false,
                        ..PasswordSettings::default()
                    },
                    "breached_check_enabled",
                )
                .unwrap(),
        )
        .await
        .unwrap();
        let settings = Arc::new(AppRuntimeSettings::from_db(
            db.clone(),
            identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        ).await.unwrap());
        let services = Arc::new(identity_boot::composition::services_from_db(db.clone(), settings.as_ref()).unwrap());
        let i18n = build_i18n().unwrap();
        let state = AppState::new(
            Arc::new(AppContext::new(AppEnvironment::Test, HealthChecksConfig::default())),
            Arc::new(AppResources::new(db.clone(), build_tera(i18n.loader()).unwrap(), i18n)),
            Arc::new(AppLifecycle::new()), settings.clone(), services.clone());
        let login_token = "installation-login-workload-test-0123456789";
        let console_token = "installation-console-workload-test-0123456789";
        let credential = |token: &str| WorkloadConfig { static_tokens: vec![SecretSourceConfig {
            token: Some(token.to_owned()), file: None, environment: None,
        }], ..Default::default() };
        let authenticator = build_workload_authenticator(&WorkloadsConfig {
            login: credential(login_token), console: credential(console_token),
        }).unwrap();
        let config: AppConfig = serde_json::from_value(json!({})).unwrap();
        let app = router::internal_router(state.clone(), &config, authenticator.clone());
        let runtime = "http://localhost/internal/workloads/self/runtime-configuration";
        let mut response = TestClient::get("http://localhost/internal/installation/status")
            .add_header("Authorization", format!("Bearer {login_token}"), true).send(&app).await;
        assert_eq!(response.take_json::<Value>().await.unwrap()["installed"], false);
        for token in [login_token, console_token] {
            let response = TestClient::get(runtime)
                .add_header("Authorization", format!("Bearer {token}"), true).send(&app).await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        }
        let install = json!({
            "username": "installverify-owner", "email": "invalid", "password": "Local!J7pV2zR9kM4xQ6s",
            "domain": "https://identity.example.test", "application_url": "https://identity.example.test",
            "console_url": "https://identity.example.test", "signing_algorithm": "ES256", "key_algorithm": "ECDSA_P256",
        });
        if let Ok(node) = env::var("IDENTITY_TEST_LOGIN_NODE") {
            login_installer::verify(&node,
                router::internal_router(state, &config, authenticator),
                login_token, &install).await;
        } else {
        let mut response = TestClient::post("http://localhost/internal/installation")
            .add_header("Authorization", format!("Bearer {login_token}"), true)
            .add_header("Accept-Language", "zh-CN", true).json(&install).send(&app).await;
        assert!(response.status_code.unwrap().is_client_error());
        let error = response.take_string().await.unwrap();
        assert!(error.contains("邮箱"));
        assert!(!services.install().is_initialized());
        let mut install = install.clone();
        install["email"] = json!("installverify-owner@example.test");
        let mut response = TestClient::post("http://localhost/internal/installation")
            .add_header("Authorization", format!("Bearer {login_token}"), true)
            .json(&install).send(&app).await;
        let status = response.status_code;
        let body = response.take_string().await.unwrap();
        assert!(status.unwrap().is_success(), "{status:?}: {body}");
        }
        let mut response = TestClient::get(runtime)
            .add_header("Authorization", format!("Bearer {console_token}"), true).send(&app).await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        let console: Value = response.take_json().await.unwrap();
        let console_oid = read_section::<AppSettings, _>(&db)
            .await
            .unwrap()
            .console_client_id
            .unwrap();
        assert_eq!(console["clientId"], identity_domain::protocol::identifier::client_id(console_oid));
        assert_eq!(console["redirectUri"], "https://identity.example.test/console/callback");
        assert_eq!(console["postLogoutRedirectUri"], "https://identity.example.test/console/logout");
        assert_eq!(console["accountUrl"], "https://identity.example.test/account");
        assert!(console.get("oauth_client").is_none());
        let mut response = TestClient::get(runtime)
            .add_header("Authorization", format!("Bearer {login_token}"), true).send(&app).await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        let login: Value = response.take_json().await.unwrap();
        assert_eq!(login["applications"]["console_domain"], "https://identity.example.test/console");
        assert!(login["oauth_client"]["client_secret"].as_str().is_some());
        let client = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "SELECT o.post_logout_redirect_uris AS logout, p.redirect_uris AS redirects \
             FROM client c JOIN client_openid_connect o ON o.client_id=c.id \
             JOIN client_openid_connect_platform p ON p.client_openid_connect_id=o.id \
             WHERE c.oid=$1", [console_oid.into()]))
            .await.unwrap().unwrap();
        assert_eq!(client.try_get::<Value>("", "logout").unwrap(), json!(["https://identity.example.test/console/logout"]));
        assert!(client.try_get::<Value>("", "redirects").unwrap().to_string().contains("/console/callback"));
        // Installation records every object it created as the system's action.
        let audit = db.query_one_raw(Statement::from_string(DbBackend::Postgres,
            "SELECT count(*) FILTER (WHERE action='user_create') AS users, \
                    count(*) FILTER (WHERE action='client_create') AS clients, \
                    count(*) FILTER (WHERE action='key_create') AS keys, \
                    count(*) FILTER (WHERE actor_kind<>'system') AS others FROM audit".to_owned()))
            .await.unwrap().unwrap();
        assert_eq!(audit.try_get::<i64>("", "users").unwrap(), 1);
        assert_eq!(audit.try_get::<i64>("", "clients").unwrap(), 2, "account and Console clients");
        assert_eq!(audit.try_get::<i64>("", "keys").unwrap(), 2, "signing and encryption keys");
        assert_eq!(audit.try_get::<i64>("", "others").unwrap(), 0);
        // Every stored binding is named by its own Global ID, the installed
        // signing key's included.
        let bindings = db.query_all_raw(Statement::from_string(DbBackend::Postgres,
            "SELECT oid, jwk->>'kid' AS kid FROM key_jwk".to_owned())).await.unwrap();
        assert!(!bindings.is_empty());
        for binding in &bindings {
            let oid = binding.try_get::<uuid::Uuid>("", "oid").unwrap();
            assert_eq!(
                binding.try_get::<Option<String>>("", "kid").unwrap(),
                Some(identity_domain::protocol::identifier::key_id(oid)),
            );
        }
        let count = db.query_one_raw(Statement::from_string(DbBackend::Postgres,
            "SELECT count(*) AS total FROM client".to_owned())).await.unwrap().unwrap();
        let before = count.try_get::<i64>("", "total").unwrap();
        // The account center keeps its token in a cookie, so an installation
        // made before the setting existed is moved to opaque tokens too.
        let login_oid = read_section::<AppSettings, _>(&db).await.unwrap().login_client_id.unwrap();
        let token_format_of = |oid: uuid::Uuid| {
            let db = &db;
            async move {
            db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
                "SELECT o.settings->>'access_token_format' AS format FROM client c \
                 JOIN client_openid_connect o ON o.client_id=c.id WHERE c.oid=$1", [oid.into()]))
                .await.unwrap().unwrap().try_get::<Option<String>>("", "format").unwrap()
            }
        };
        let token_format = || token_format_of(login_oid);
        assert_eq!(token_format().await.as_deref(), Some("opaque"));
        db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres,
            "UPDATE client_openid_connect SET settings = settings - 'access_token_format' \
             WHERE client_id=(SELECT id FROM client WHERE oid=$1)", [login_oid.into()]))
            .await.unwrap();
        assert_eq!(token_format().await, None);
        seed::login::ensure_login_client(&db).await.unwrap();
        assert_eq!(token_format().await.as_deref(), Some("opaque"));
        console::ensure_console_client(&db, &console_seed).await.unwrap();
        console::ensure_console_client(&db, &console_seed).await.unwrap();
        // Console tells from the `kid` whether a key revocation ends its
        // session, so it keeps JWTs whatever the instance default.
        assert_eq!(token_format_of(console_oid).await.as_deref(), Some("jwt"));
        assert_eq!(
            read_section::<AppSettings, _>(&db)
                .await
                .unwrap()
                .console_client_id,
            Some(console_oid)
        );
        let count = db.query_one_raw(Statement::from_string(DbBackend::Postgres,
            "SELECT count(*) AS total FROM client".to_owned())).await.unwrap().unwrap();
        assert_eq!(count.try_get::<i64>("", "total").unwrap(), before,
            "startup must not create another Console client");
        // Reload from persisted rows, with no process public-address config.
        // The restarted instance holds the same key encryption keys.
        let reloaded = AppRuntimeSettings::from_db(db.clone(), settings.secret_sealer()).await.unwrap();
        let restarted = identity_boot::composition::services_from_db(db.clone(), &reloaded).unwrap();
        assert_eq!(serde_json::to_value(restarted.console_runtime().runtime_config("test").unwrap().unwrap()).unwrap(), console);
        let response = TestClient::post("http://localhost/internal/installation")
            .add_header("Authorization", format!("Bearer {login_token}"), true)
            .json(&install).send(&app).await;
        assert!(response.status_code.unwrap().is_client_error(), "installation cannot run twice");
    }).await;
}
