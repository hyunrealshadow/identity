//! Conformance-environment seed.
//!
//! Creates two fixed test users and OIDC clients that the OpenID Conformance
//! Test Suite expects.  This module is only called when `APP_ENV=conformance`.
//!
//! Fixed identities and credentials are inserted only when absent. Client
//! response types, grants and logout metadata are reconciled on restart so older test volumes receive
//! corrected fixture settings too.

use crate::database::repository::client::openid_connect_row::{
    openid_connect_row_id, openid_connect_row_of,
};
use identity_domain::audit::{AuditAction, AuditActor, AuditRecord};
use std::env;

use async_trait::async_trait;
use identity_application::{
    auth::password::{HashOptions, PasswordHasher},
    authentication::settings::PasswordSettings,
    openid_connect::settings::{DynamicRegistrationSettings, OpenIdConnectSettings},
    setting::SettingChanges,
    user::{Argon2Options, Argon2Variant, Argon2Version},
};
use identity_application::{client::credential::seal_credential, secret::SecretSealer};
use identity_domain::client::{ClientCredentialData, ClientCredentialOid, GrantType};
use identity_domain::oauth_grant::ResponseType;
use identity_domain::protocol::TokenEndpointAuthMethod;
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    Set, TransactionTrait,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tracing::{debug, info};
use uuid::Uuid;

use super::{
    Seed,
    oauth_resource::graphql_resource_id,
    scope::{BUILT_IN_OPENID_CONNECT_SCOPES, resolve_builtin_scope_ids},
};
use crate::{
    application::{error::AppError, user::CredentialType},
    auth::password::PasswordHasherImpl,
    database::{
        entity::{
            client,
            client::{Column as ClientColumn, Entity as ClientEntity},
            client_openid_connect,
            client_openid_connect::{
                Column as ClientOpenIdConnectColumn, Entity as ClientOpenIdConnectEntity,
            },
            client_openid_connect_credential::{
                Column as ClientOpenIdConnectCredentialColumn,
                Entity as ClientOpenIdConnectCredentialEntity,
            },
            client_openid_connect_platform,
            client_openid_connect_platform::{
                Column as ClientOpenIdConnectPlatformColumn,
                Entity as ClientOpenIdConnectPlatformEntity,
            },
            client_scope,
            client_scope::{Column as ClientScopeColumn, Entity as ClientScopeEntity},
            user,
            user::{Column as UserColumn, Entity as UserEntity},
            user_credential,
        },
        repository::audit,
        repository::{client::insert_credential, setting::write_settings},
        timestamp::DbTimestamp,
    },
};

/// Seed that creates the fixed conformance test user and OIDC clients,
/// sealing their secrets with `sealer`.
pub struct ConformanceSeed {
    pub sealer: Arc<SecretSealer>,
}

#[async_trait]
impl Seed for ConformanceSeed {
    fn name(&self) -> &'static str {
        "conformance"
    }

    async fn run(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        run(db, &self.sealer).await
    }
}

/// Fixed UUIDs so every fresh container produces the same client_id that the
/// conformance suite config references.
const USER_OID: &str = "00000000-0000-0000-0000-000000000001";
const USER_CRED_OID: &str = "00000000-0000-0000-0000-000000000002";
const SECOND_USER_OID: &str = "00000000-0000-0000-0000-000000000003";
const SECOND_USER_CRED_OID: &str = "00000000-0000-0000-0000-000000000004";
const BASIC_CLIENT_OID: &str = "00000001-0000-0000-0000-000000000001";
const BASIC_CLIENT_CRED_OID: &str = "00000001-0000-0000-0000-000000000002";
const BASIC_CLIENT_POST_OID: &str = "00000002-0000-0000-0000-000000000001";
const BASIC_CLIENT_POST_CRED_OID: &str = "00000002-0000-0000-0000-000000000002";
const IMPLICIT_CLIENT_OID: &str = "00000003-0000-0000-0000-000000000001";
const IMPLICIT_CLIENT_CRED_OID: &str = "00000003-0000-0000-0000-000000000002";
const IMPLICIT_CLIENT_POST_OID: &str = "00000004-0000-0000-0000-000000000001";
const IMPLICIT_CLIENT_POST_CRED_OID: &str = "00000004-0000-0000-0000-000000000002";
const HYBRID_CLIENT_OID: &str = "00000005-0000-0000-0000-000000000001";
const HYBRID_CLIENT_CRED_OID: &str = "00000005-0000-0000-0000-000000000002";
const HYBRID_CLIENT_POST_OID: &str = "00000006-0000-0000-0000-000000000001";
const HYBRID_CLIENT_POST_CRED_OID: &str = "00000006-0000-0000-0000-000000000002";
const BACKCHANNEL_CLIENT_OID: &str = "00000010-0000-0000-0000-000000000001";
const FRONTCHANNEL_CLIENT_OID: &str = "00000011-0000-0000-0000-000000000001";
const ALL_FLOWS_CLIENT_OID: &str = "00000012-0000-0000-0000-000000000001";
const ALL_FLOWS_GRANT_TYPES: &[GrantType] = &[
    GrantType::AuthorizationCode,
    GrantType::Implicit,
    GrantType::RefreshToken,
];
const ALL_FLOWS_RESPONSE_TYPES: &[ResponseType] = &[
    ResponseType::Code,
    ResponseType::IdToken,
    ResponseType::TokenIdToken,
    ResponseType::CodeIdToken,
    ResponseType::CodeToken,
    ResponseType::CodeTokenIdToken,
];

pub const CONFORMANCE_USERNAME: &str = "conformance-test";
pub const CONFORMANCE_EMAIL: &str = "conformance-test@example.com";
/// Password used by the Python browser driver through the standard login UI.
pub const CONFORMANCE_PASSWORD: &str = "ConformanceTest1!";
pub const CONFORMANCE_SECOND_USERNAME: &str = "conformance-test-2";
pub const CONFORMANCE_SECOND_EMAIL: &str = "conformance-test-2@example.com";
pub const CONFORMANCE_SECOND_PASSWORD: &str = "ConformanceTest2!";

pub const CONFORMANCE_BASIC_CLIENT_NAME: &str = "OpenID Conformance Suite (Basic)";
pub const CONFORMANCE_BASIC_CLIENT_SECRET: &str = "conformance-basic-secret-at-least-32-bytes";
pub const CONFORMANCE_BASIC_CLIENT_POST_SECRET: &str = "conformance-secret-2";
pub const CONFORMANCE_IMPLICIT_CLIENT_NAME: &str = "OpenID Conformance Suite (Implicit)";
pub const CONFORMANCE_IMPLICIT_CLIENT_SECRET: &str = "conformance-implicit-secret";
pub const CONFORMANCE_IMPLICIT_CLIENT_POST_SECRET: &str = "conformance-implicit-secret-2";
pub const CONFORMANCE_HYBRID_CLIENT_NAME: &str = "OpenID Conformance Suite (Hybrid)";
pub const CONFORMANCE_HYBRID_CLIENT_SECRET: &str = "conformance-hybrid-secret";
pub const CONFORMANCE_HYBRID_CLIENT_POST_SECRET: &str = "conformance-hybrid-secret-2";

struct ConformanceClientSpec {
    oid: &'static str,
    credential_oid: &'static str,
    name: &'static str,
    secret: &'static str,
    token_endpoint_auth_method: TokenEndpointAuthMethod,
    grant_types: &'static [GrantType],
    response_types: &'static [ResponseType],
}

struct ConformanceOidcMetadataValues {
    grant_types: Value,
    response_types: Value,
    token_endpoint_auth_methods: Option<Value>,
    post_logout_redirect_uris: Option<Value>,
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: Option<bool>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<bool>,
    settings: Value,
}

/// Run the conformance seed.  Safe to call multiple times.
pub async fn run(db: &DatabaseConnection, sealer: &SecretSealer) -> Result<(), AppError> {
    let txn = db.begin().await.map_err(AppError::internal)?;

    let now = Timestamp::now();

    write_settings(&txn, conformance_settings()?).await?;

    // Seed each account independently so an existing single-account database
    // gains the second account without replacing the first account's credentials.
    for (oid, credential_oid, username, email, password) in [
        (
            USER_OID,
            USER_CRED_OID,
            CONFORMANCE_USERNAME,
            CONFORMANCE_EMAIL,
            CONFORMANCE_PASSWORD,
        ),
        (
            SECOND_USER_OID,
            SECOND_USER_CRED_OID,
            CONFORMANCE_SECOND_USERNAME,
            CONFORMANCE_SECOND_EMAIL,
            CONFORMANCE_SECOND_PASSWORD,
        ),
    ] {
        let user_oid: Uuid = oid.parse().expect("conformance user OID is valid");
        let user_cred_oid: Uuid = credential_oid
            .parse()
            .expect("conformance credential OID is valid");
        let existing_user = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid))
            .one(&txn)
            .await
            .map_err(AppError::internal)?;

        if let Some(_user) = existing_user {
            debug!("conformance seed: user already exists, skipping");
        } else {
            // Hash the password using the same Argon2id defaults as the rest of the app.
            let password_json = hash_conformance_password(password)?;

            let created_user = user::ActiveModel {
                oid: Set(user_oid),
                email: Set(email.to_owned()),
                email_normalized: Set(email.to_owned()),
                name: Set(username.to_owned()),
                name_normalized: Set(username.to_owned()),
                given_name: Set(Some("Conformance".to_owned())),
                family_name: Set(Some("Test".to_owned())),
                middle_name: Set(Some("Conformance Test".to_owned())),
                nickname: Set(Some(username.to_owned())),
                profile: Set(Some(format!("users/{user_oid}"))),
                picture: Set(Some(format!("users/{user_oid}/picture"))),
                website: Set(Some(format!("users/{user_oid}"))),
                gender: Set(Some("unspecified".to_owned())),
                birthdate: Set(Some("1970-01-01".to_owned())),
                zone_info: Set(Some("UTC".to_owned())),
                locale: Set(Some("en-US".to_owned())),
                email_verified: Set(true),
                phone_number: Set(Some("+12025550123".to_owned())),
                phone_number_verified: Set(Some(true)),
                address_formatted: Set(Some(
                    "1 Main St\nConformance City, CA 94000\nUS".to_owned(),
                )),
                address_street_address: Set(Some("1 Main St".to_owned())),
                address_locality: Set(Some("Conformance City".to_owned())),
                address_region: Set(Some("CA".to_owned())),
                address_postal_code: Set(Some("94000".to_owned())),
                address_country: Set(Some("US".to_owned())),
                failed_attempts: Set(0),
                enabled: Set(true),
                locked: Set(false),
                locked_until: Set(None),
                created_at: Set(now.into()),
                updated_at: Set(None),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(AppError::internal)?;

            let _ = user_credential::ActiveModel {
                oid: Set(user_cred_oid),
                user_id: Set(created_user.id),
                r#type: Set(CredentialType::Password.to_string()),
                data: Set(password_json),
                created_at: Set(now.into()),
                updated_at: Set(None),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(AppError::internal)?;

            info!("conformance seed: created test user");
        };
    }

    // ── OIDC clients ───────────────────────────────────────────────────────

    for spec in conformance_client_specs() {
        let (client_id, client_oid, mut material_change) =
            ensure_conformance_client(&txn, sealer, spec, now).await?;
        material_change |= ensure_web_platform_redirect_uri(&txn, client_id).await?;
        material_change |= assign_all_built_in_oidc_scopes(&txn, client_id).await?;

        if material_change {
            audit::record(
                &txn,
                AuditRecord::success(AuditAction::ClientUpdate, client_oid)
                    .actor(AuditActor::system()),
            )
            .await
            .map_err(AppError::internal)?;
        }
    }

    txn.commit().await.map_err(AppError::internal)?;

    Ok(())
}

/// Enable dynamic registration and disable external breached-password lookups
/// so conformance environments without outbound HIBP access can auto-install.
fn conformance_settings() -> Result<SettingChanges, AppError> {
    Ok(SettingChanges::default()
        .set_section_field(
            &OpenIdConnectSettings {
                dynamic_registration: DynamicRegistrationSettings { enabled: true },
                ..OpenIdConnectSettings::default()
            },
            "dynamic_registration.enabled",
        )?
        .set_section_field(
            &PasswordSettings {
                breached_check_enabled: false,
                ..PasswordSettings::default()
            },
            "breached_check_enabled",
        )?)
}

fn conformance_client_specs() -> &'static [ConformanceClientSpec] {
    &[
        ConformanceClientSpec {
            oid: BASIC_CLIENT_OID,
            credential_oid: BASIC_CLIENT_CRED_OID,
            name: CONFORMANCE_BASIC_CLIENT_NAME,
            secret: CONFORMANCE_BASIC_CLIENT_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[GrantType::AuthorizationCode, GrantType::RefreshToken],
            response_types: &[ResponseType::Code],
        },
        ConformanceClientSpec {
            oid: "00000007-0000-0000-0000-000000000001",
            credential_oid: "00000007-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (Basic second client)",
            secret: "conformance-basic-secondary-secret",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[GrantType::AuthorizationCode, GrantType::RefreshToken],
            response_types: &[ResponseType::Code],
        },
        ConformanceClientSpec {
            oid: BASIC_CLIENT_POST_OID,
            credential_oid: BASIC_CLIENT_POST_CRED_OID,
            name: "OpenID Conformance Suite (Basic client_secret_post)",
            secret: CONFORMANCE_BASIC_CLIENT_POST_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            grant_types: &[GrantType::AuthorizationCode, GrantType::RefreshToken],
            response_types: &[ResponseType::Code],
        },
        ConformanceClientSpec {
            oid: IMPLICIT_CLIENT_OID,
            credential_oid: IMPLICIT_CLIENT_CRED_OID,
            name: CONFORMANCE_IMPLICIT_CLIENT_NAME,
            secret: CONFORMANCE_IMPLICIT_CLIENT_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[GrantType::Implicit],
            response_types: &[ResponseType::IdToken, ResponseType::TokenIdToken],
        },
        ConformanceClientSpec {
            oid: "00000008-0000-0000-0000-000000000001",
            credential_oid: "00000008-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (Implicit second client)",
            secret: "conformance-implicit-secondary-secret",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[GrantType::Implicit],
            response_types: &[ResponseType::IdToken, ResponseType::TokenIdToken],
        },
        ConformanceClientSpec {
            oid: IMPLICIT_CLIENT_POST_OID,
            credential_oid: IMPLICIT_CLIENT_POST_CRED_OID,
            name: "OpenID Conformance Suite (Implicit client_secret_post)",
            secret: CONFORMANCE_IMPLICIT_CLIENT_POST_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            grant_types: &[GrantType::Implicit],
            response_types: &[ResponseType::IdToken, ResponseType::TokenIdToken],
        },
        ConformanceClientSpec {
            oid: HYBRID_CLIENT_OID,
            credential_oid: HYBRID_CLIENT_CRED_OID,
            name: CONFORMANCE_HYBRID_CLIENT_NAME,
            secret: CONFORMANCE_HYBRID_CLIENT_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[
                GrantType::AuthorizationCode,
                GrantType::Implicit,
                GrantType::RefreshToken,
            ],
            response_types: &[
                ResponseType::CodeIdToken,
                ResponseType::CodeToken,
                ResponseType::CodeTokenIdToken,
            ],
        },
        ConformanceClientSpec {
            oid: "00000009-0000-0000-0000-000000000001",
            credential_oid: "00000009-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (Hybrid second client)",
            secret: "conformance-hybrid-secondary-secret",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: &[
                GrantType::AuthorizationCode,
                GrantType::Implicit,
                GrantType::RefreshToken,
            ],
            response_types: &[
                ResponseType::CodeIdToken,
                ResponseType::CodeToken,
                ResponseType::CodeTokenIdToken,
            ],
        },
        ConformanceClientSpec {
            oid: HYBRID_CLIENT_POST_OID,
            credential_oid: HYBRID_CLIENT_POST_CRED_OID,
            name: "OpenID Conformance Suite (Hybrid client_secret_post)",
            secret: CONFORMANCE_HYBRID_CLIENT_POST_SECRET,
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            grant_types: &[
                GrantType::AuthorizationCode,
                GrantType::Implicit,
                GrantType::RefreshToken,
            ],
            response_types: &[
                ResponseType::CodeIdToken,
                ResponseType::CodeToken,
                ResponseType::CodeTokenIdToken,
            ],
        },
        ConformanceClientSpec {
            oid: BACKCHANNEL_CLIENT_OID,
            credential_oid: "00000010-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (Backchannel logout)",
            secret: "conformance-backchannel-secret",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: ALL_FLOWS_GRANT_TYPES,
            response_types: ALL_FLOWS_RESPONSE_TYPES,
        },
        ConformanceClientSpec {
            oid: FRONTCHANNEL_CLIENT_OID,
            credential_oid: "00000011-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (Frontchannel logout)",
            secret: "conformance-frontchannel-secret",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: ALL_FLOWS_GRANT_TYPES,
            response_types: ALL_FLOWS_RESPONSE_TYPES,
        },
        ConformanceClientSpec {
            oid: ALL_FLOWS_CLIENT_OID,
            credential_oid: "00000012-0000-0000-0000-000000000002",
            name: "OpenID Conformance Suite (All response types)",
            secret: "conformance-all-flows-secret-at-least-32-bytes",
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            grant_types: ALL_FLOWS_GRANT_TYPES,
            response_types: ALL_FLOWS_RESPONSE_TYPES,
        },
    ]
}

async fn ensure_conformance_client(
    db: &impl ConnectionTrait,
    sealer: &SecretSealer,
    spec: &ConformanceClientSpec,
    now: Timestamp,
) -> Result<(i64, Uuid, bool), AppError> {
    let client_oid: Uuid = spec.oid.parse().expect("client OID literal is valid");
    let credential_oid: Uuid = spec
        .credential_oid
        .parse()
        .expect("client credential OID literal is valid");

    let existing_client = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid))
        .one(db)
        .await
        .map_err(AppError::internal)?;

    let (client_id, mut material_change) = if let Some(row) = existing_client {
        let client_id = row.id;
        let mut material_change = false;
        if !row.built_in {
            let mut active: client::ActiveModel = row.into();
            active.built_in = Set(true);
            active.update(db).await.map_err(AppError::internal)?;
            material_change = true;
        }
        (client_id, material_change)
    } else {
        let client_id = client::ActiveModel {
            oid: Set(client_oid),
            protocol: Set("openid_connect".to_owned()),
            name: Set(spec.name.to_owned()),
            names: Set(None),
            description: Set(None),
            built_in: Set(true),
            created_at: Set(now.into()),
            updated_at: Set(None),
            ..Default::default()
        }
        .insert(db)
        .await
        .map_err(AppError::internal)?
        .id;
        (client_id, true)
    };

    material_change |= ensure_conformance_oidc_metadata(db, client_id, spec, now).await?;
    ensure_conformance_client_secret(db, sealer, client_id, credential_oid, spec.secret, now)
        .await?;

    Ok((client_id, client_oid, material_change))
}

async fn ensure_conformance_oidc_metadata(
    db: &impl ConnectionTrait,
    client_id: i64,
    spec: &ConformanceClientSpec,
    now: Timestamp,
) -> Result<bool, AppError> {
    let values = conformance_oidc_metadata_values(spec);

    let existing = ClientOpenIdConnectEntity::find()
        .filter(ClientOpenIdConnectColumn::ClientId.eq(client_id))
        .one(db)
        .await
        .map_err(AppError::internal)?;

    if let Some(existing) = existing {
        // Repair older conformance volumes too, without replacing credentials
        // or unrelated client settings.
        if existing.grant_types.as_ref() != Some(&values.grant_types)
            || existing.response_types.as_ref() != Some(&values.response_types)
            || existing.post_logout_redirect_uris != values.post_logout_redirect_uris
            || existing.frontchannel_logout_uri != values.frontchannel_logout_uri
            || existing.frontchannel_logout_session_required
                != values.frontchannel_logout_session_required
            || existing.backchannel_logout_uri != values.backchannel_logout_uri
            || existing.backchannel_logout_session_required
                != values.backchannel_logout_session_required
        {
            let mut active: client_openid_connect::ActiveModel = existing.into();
            active.grant_types = Set(Some(values.grant_types));
            active.response_types = Set(Some(values.response_types));
            active.post_logout_redirect_uris = Set(values.post_logout_redirect_uris);
            active.frontchannel_logout_uri = Set(values.frontchannel_logout_uri);
            active.frontchannel_logout_session_required =
                Set(values.frontchannel_logout_session_required);
            active.backchannel_logout_uri = Set(values.backchannel_logout_uri);
            active.backchannel_logout_session_required =
                Set(values.backchannel_logout_session_required);
            active.updated_at = Set(Some(now.into()));
            active.update(db).await.map_err(AppError::internal)?;
            return Ok(true);
        }
        return Ok(false);
    }

    client_openid_connect::ActiveModel {
        client_id: Set(client_id),
        grant_types: Set(Some(values.grant_types)),
        response_types: Set(Some(values.response_types)),
        token_endpoint_auth_methods: Set(values.token_endpoint_auth_methods),
        post_logout_redirect_uris: Set(values.post_logout_redirect_uris),
        frontchannel_logout_uri: Set(values.frontchannel_logout_uri),
        frontchannel_logout_session_required: Set(values.frontchannel_logout_session_required),
        backchannel_logout_uri: Set(values.backchannel_logout_uri),
        backchannel_logout_session_required: Set(values.backchannel_logout_session_required),
        settings: Set(values.settings),
        created_at: Set(now.into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(db)
    .await
    .map_err(AppError::internal)?;

    Ok(true)
}

fn conformance_oidc_metadata_values(spec: &ConformanceClientSpec) -> ConformanceOidcMetadataValues {
    ConformanceOidcMetadataValues {
        grant_types: json!(
            spec.grant_types
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>()
        ),
        response_types: json!(
            spec.response_types
                .iter()
                .map(AsRef::<str>::as_ref)
                .collect::<Vec<_>>()
        ),
        token_endpoint_auth_methods: Some(json!([spec.token_endpoint_auth_method.to_string()])),
        post_logout_redirect_uris: Some(conformance_post_logout_redirect_uris()),
        // Only the dedicated logout clients register notification endpoints.
        frontchannel_logout_uri: (spec.oid == FRONTCHANNEL_CLIENT_OID)
            .then(conformance_frontchannel_logout_uri),
        frontchannel_logout_session_required: (spec.oid == FRONTCHANNEL_CLIENT_OID).then_some(true),
        backchannel_logout_uri: (spec.oid == BACKCHANNEL_CLIENT_OID)
            .then(conformance_backchannel_logout_uri),
        backchannel_logout_session_required: (spec.oid == BACKCHANNEL_CLIENT_OID).then_some(true),
        settings: conformance_client_settings(),
    }
}

async fn ensure_conformance_client_secret(
    db: &impl ConnectionTrait,
    sealer: &SecretSealer,
    client_id: i64,
    credential_oid: Uuid,
    secret: &str,
    now: Timestamp,
) -> Result<(), AppError> {
    let exists = ClientOpenIdConnectCredentialEntity::find()
        .filter(ClientOpenIdConnectCredentialColumn::Oid.eq(credential_oid))
        .one(db)
        .await
        .map_err(AppError::internal)?
        .is_some();

    if exists {
        return Ok(());
    }

    let openid_connect_id = openid_connect_row_id(db, client_id)
        .await
        .map_err(AppError::internal)?;
    let credential = seal_credential(
        sealer,
        ClientCredentialOid::from_uuid(credential_oid),
        ClientCredentialData::ClientSecret {
            secret: secret.to_owned(),
        },
    )
    .map_err(AppError::internal)?;
    insert_credential(db, openid_connect_id, &credential, DbTimestamp::NEVER, now)
        .await
        .map_err(AppError::internal)?;

    Ok(())
}

fn conformance_suite_uri(default_uri: &str) -> String {
    let suite_url = env::var("CONFORMANCE_SUITE_URL")
        .unwrap_or_else(|_| "https://localhost.emobix.co.uk:8443".to_owned());
    let alias = env::var("CONFORMANCE_ALIAS").ok();
    map_conformance_suite_uri(default_uri, &suite_url, alias.as_deref())
}

fn map_conformance_suite_uri(default_uri: &str, suite_url: &str, alias: Option<&str>) -> String {
    let path = default_uri
        .strip_prefix("https://localhost.emobix.co.uk:8443")
        .expect("conformance callback uses the default suite origin");
    if let Some(alias) = alias {
        let suffix = path.rsplit('/').next().unwrap_or("callback");
        format!(
            "{}/test/a/{alias}/{suffix}",
            suite_url.trim_end_matches('/')
        )
    } else {
        format!("{}{path}", suite_url.trim_end_matches('/'))
    }
}

fn conformance_redirect_uris() -> Value {
    json!([
        conformance_suite_uri("https://localhost.emobix.co.uk:8443/test/a/identity/callback"),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-formpost-basic/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-formpost-implicit/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-formpost-hybrid/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-rp-init-logout/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-session/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-backchannel/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-config/callback"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-3rdparty-init-login/callback"
        )
    ])
}

fn conformance_post_logout_redirect_uris() -> Value {
    json!([
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/post_logout_redirect"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-rp-init-logout/post_logout_redirect"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-session/post_logout_redirect"
        ),
        conformance_suite_uri(
            "https://localhost.emobix.co.uk:8443/test/a/identity-backchannel/post_logout_redirect"
        )
    ])
}

fn conformance_frontchannel_logout_uri() -> String {
    conformance_suite_uri(
        "https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/frontchannel_logout",
    )
}

fn conformance_backchannel_logout_uri() -> String {
    conformance_suite_uri(
        "https://localhost.emobix.co.uk:8443/test/a/identity-backchannel/backchannel_logout",
    )
}

fn conformance_client_settings() -> Value {
    json!({
        "skip_consent": false,
        "include_scoped_claims_in_id_token": false,
        "include_scoped_claims_in_access_token": false
    })
}

async fn ensure_web_platform_redirect_uri(
    db: &impl ConnectionTrait,
    client_id: i64,
) -> Result<bool, AppError> {
    let exists = ClientOpenIdConnectPlatformEntity::find()
        .filter(
            ClientOpenIdConnectPlatformColumn::ClientOpenidConnectId
                .in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(ClientOpenIdConnectPlatformColumn::Platform.eq("web"))
        .one(db)
        .await
        .map_err(AppError::internal)?
        .is_some();

    if exists {
        return Ok(false);
    }

    let openid_connect_id = openid_connect_row_id(db, client_id)
        .await
        .map_err(AppError::internal)?;
    client_openid_connect_platform::ActiveModel {
        client_openid_connect_id: Set(openid_connect_id),
        platform: Set("web".to_owned()),
        redirect_uris: Set(Some(conformance_redirect_uris())),
        created_at: Set(Timestamp::now().into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(db)
    .await
    .map_err(AppError::internal)?;

    Ok(true)
}

/// Hash the test account password with the same Argon2id defaults the app uses,
/// and return the serialised `Password` JSON value ready for the DB.
fn hash_conformance_password(password: &str) -> Result<Value, AppError> {
    let password = PasswordHasherImpl::new()
        .hash(
            password,
            &HashOptions::Argon2(Argon2Options {
                variant: Argon2Variant::Argon2id,
                version: Argon2Version::Argon2013,
                time_cost: 1,
                memory_cost: 4_096,
                parallelism: 1,
            }),
        )
        .map_err(AppError::internal)?;

    crate::database::repository::user::encode_password(&password).map_err(AppError::internal)
}

/// Conformance clients receive the base OpenID Connect scope set only.
/// Management scopes are excluded from this client scope ceiling.
async fn assign_all_built_in_oidc_scopes(
    db: &impl ConnectionTrait,
    client_id: i64,
) -> Result<bool, AppError> {
    let graphql_resource_id = graphql_resource_id(db).await?;
    let names = BUILT_IN_OPENID_CONNECT_SCOPES
        .iter()
        .map(|scope| scope.code)
        .collect::<Vec<_>>();
    // Default scope names are exact codes or trusted selectors; the helper
    // expands any selector against concrete catalog rows for this resource.
    let scope_ids = resolve_builtin_scope_ids(db, &names, graphql_resource_id).await?;
    let mut changed = false;
    for scope_id in scope_ids {
        let existing = ClientScopeEntity::find()
            .filter(ClientScopeColumn::ClientId.eq(client_id))
            .filter(ClientScopeColumn::ScopeId.eq(scope_id))
            .one(db)
            .await
            .map_err(AppError::internal)?;

        if existing.is_none() {
            client_scope::ActiveModel {
                client_id: Set(client_id),
                scope_id: Set(scope_id),
                ..Default::default()
            }
            .insert(db)
            .await
            .map_err(AppError::internal)?;
            changed = true;
        }
    }

    Ok(changed)
}

#[cfg(test)]
mod tests {
    use identity_application::{
        authentication::settings::PasswordSettings,
        openid_connect::settings::OpenIdConnectSettings, setting::SettingsSnapshot,
    };

    use super::{
        conformance_client_specs, conformance_oidc_metadata_values,
        conformance_post_logout_redirect_uris, conformance_settings, map_conformance_suite_uri,
    };

    #[test]
    fn conformance_settings_enable_dynamic_registration_and_disable_breached_password_lookup() {
        let snapshot = SettingsSnapshot::default().with_changes(&conformance_settings().unwrap());
        assert!(
            snapshot
                .section::<OpenIdConnectSettings>()
                .dynamic_registration
                .enabled
        );
        assert!(
            !snapshot
                .section::<PasswordSettings>()
                .breached_check_enabled
        );
    }

    #[test]
    fn hosted_callbacks_use_the_official_origin_and_unique_alias() {
        for endpoint in ["callback", "post_logout_redirect", "backchannel_logout"] {
            let original = format!(
                "https://localhost.emobix.co.uk:8443/test/a/identity-backchannel/{endpoint}"
            );
            assert_eq!(
                map_conformance_suite_uri(
                    &original,
                    "https://www.certification.openid.net/",
                    Some("identity-123-backchannel"),
                ),
                format!(
                    "https://www.certification.openid.net/test/a/identity-123-backchannel/{endpoint}"
                ),
            );
        }
    }

    #[test]
    fn all_flow_and_logout_clients_allow_every_supported_response_type() {
        use serde_json::json;

        for oid in [
            super::ALL_FLOWS_CLIENT_OID,
            super::BACKCHANNEL_CLIENT_OID,
            super::FRONTCHANNEL_CLIENT_OID,
        ] {
            let spec = conformance_client_specs()
                .iter()
                .find(|s| s.oid == oid)
                .unwrap();
            let values = conformance_oidc_metadata_values(spec);
            assert_eq!(
                values.response_types,
                json!([
                    "code",
                    "id_token",
                    "id_token token",
                    "code id_token",
                    "code token",
                    "code id_token token"
                ])
            );
            assert_eq!(
                values.grant_types,
                json!(["authorization_code", "implicit", "refresh_token"])
            );
        }
        let basic = conformance_oidc_metadata_values(&conformance_client_specs()[0]);
        assert_eq!(basic.response_types, json!(["code"]));
        // The RP logout bad-id-token-hint test signs an HS256 JWT with this secret.
        let logout_client = conformance_client_specs()
            .iter()
            .find(|s| s.oid == super::ALL_FLOWS_CLIENT_OID)
            .unwrap();
        assert!(logout_client.secret.len() >= 32);
    }

    #[test]
    fn only_dedicated_clients_register_logout_notifications() {
        for spec in conformance_client_specs() {
            let values = conformance_oidc_metadata_values(spec);
            if spec.oid != super::FRONTCHANNEL_CLIENT_OID {
                assert_eq!(values.frontchannel_logout_uri, None);
                assert_eq!(values.frontchannel_logout_session_required, None);
            }
            if spec.oid != super::BACKCHANNEL_CLIENT_OID {
                assert_eq!(values.backchannel_logout_uri, None);
                assert_eq!(values.backchannel_logout_session_required, None);
            }
        }
    }

    #[test]
    fn frontchannel_client_registers_its_own_notification_endpoint() {
        let spec = conformance_client_specs()
            .iter()
            .find(|spec| spec.oid == super::FRONTCHANNEL_CLIENT_OID)
            .unwrap();
        let values = conformance_oidc_metadata_values(spec);
        assert_eq!(
            values.frontchannel_logout_uri.as_deref(),
            Some(
                "https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/frontchannel_logout"
            )
        );
        assert_eq!(
            values.response_types,
            serde_json::json!([
                "code",
                "id_token",
                "id_token token",
                "code id_token",
                "code token",
                "code id_token token"
            ])
        );
        assert!(
            values
                .grant_types
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("implicit"))
        );
        assert_eq!(values.frontchannel_logout_session_required, Some(true));
        assert!(conformance_post_logout_redirect_uris().as_array().unwrap().contains(
            &serde_json::json!("https://localhost.emobix.co.uk:8443/test/a/identity-frontchannel/post_logout_redirect")
        ));
    }
}
