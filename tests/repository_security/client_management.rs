//! Client management writes against PostgreSQL: live authority recheck,
//! optimistic locking, built-in protection, permanent withdrawal and audit.

use identity_application::client::credential::seal_credential;
use std::collections::BTreeSet;

use identity_domain::{
    audit::AuditAction,
    authorization::{
        ActorContext, AuthorizationRepositoryError, ClientScopeAssignment,
        HumanAuthenticationContext, ManagementAuthority, ManagementScope, RequestId,
        ResourceRepository, ScopeOid, SetClientScopesTransaction,
    },
    client::{
        AccessTokenFormat, AddClientCredentialTransaction, ClientAdvancedSettings,
        ClientCredentialData, ClientCredentialOid, ClientCredentialRepository, ClientOid,
        ClientPlatform, ClientProtocolSettings, ClientRepository, ClientRepositoryError,
        ClientStateTransaction, CreateClientSecretTransaction, CreateClientTransaction, GrantType,
        NewClientCredential, NewClientSecret, OpenIdConnectClientPlatformType,
        RevokeClientCredentialTransaction, UpdateClientTransaction,
    },
    protocol::{SubjectType, TokenEndpointAuthMethod},
    user::UserOid,
};
use identity_infrastructure::database::{
    repository::{
        authorization::PgResourceRepository,
        client::{PgClientCredentialRepository, PgClientRepository},
    },
    seed,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use super::common::isolated;

pub(super) async fn sql(db: &DatabaseConnection, statement: &str) {
    db.execute_unprepared(statement).await.unwrap();
}

pub(super) async fn scalar<T: sea_orm::TryGetable>(db: &DatabaseConnection, statement: &str) -> T {
    db.query_one_raw(Statement::from_string(
        DbBackend::Postgres,
        statement.to_owned(),
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get("", "value")
    .unwrap()
}

/// A recoverable administrator must exist for any audited management write.
pub(super) async fn owner(db: &DatabaseConnection) {
    sql(db, r#"
        INSERT INTO "user"(oid,name,name_normalized,email,email_normalized,email_verified)
            VALUES(gen_random_uuid(),'owner','owner','owner@example.test','owner@example.test',true);
        INSERT INTO user_credential(oid,user_id,type,data)
            SELECT gen_random_uuid(),id,'password','{}'::jsonb FROM "user" WHERE name='owner';
        INSERT INTO user_role(oid,user_id,role_id,reason)
            SELECT gen_random_uuid(),u.id,r.id,'' FROM "user" u,
              (SELECT role_id AS id FROM role_permission GROUP BY role_id ORDER BY count(*) DESC LIMIT 1) r
            WHERE u.name='owner';
    "#).await;
}

/// A machine principal granted the given management scopes for itself.
pub(super) async fn machine(
    db: &DatabaseConnection,
    scopes: &[ManagementScope],
) -> ManagementAuthority {
    let oid = ClientOid::generate();
    let codes = scopes
        .iter()
        .map(|scope| format!("'{}'", scope.name()))
        .collect::<Vec<_>>()
        .join(",");
    sql(db, &format!(r#"
        INSERT INTO client(oid,name,protocol) VALUES('{oid}','machine-admin','openid_connect');
        INSERT INTO client_openid_connect(client_id,grant_types,token_endpoint_auth_methods)
            SELECT id,'["client_credentials"]','["client_secret_basic"]' FROM client WHERE oid='{oid}';
        INSERT INTO client_scope(client_id,scope_id,client_granted)
            SELECT c.id,s.id,true FROM client c, scope s
            WHERE c.oid='{oid}' AND s.built_in AND s.code IN ({codes});
    "#, oid = oid.as_uuid())).await;
    ManagementAuthority::new(
        ActorContext::for_client(oid, RequestId::new("client-management-test").unwrap(), None),
        scopes.iter().copied().collect::<BTreeSet<_>>(),
        oid,
    )
}

fn web_settings(redirect: &str) -> ClientProtocolSettings {
    ClientProtocolSettings {
        platforms: vec![ClientPlatform {
            platform: OpenIdConnectClientPlatformType::Web,
            redirect_uris: vec![redirect.to_owned()],
        }],
        post_logout_redirect_uris: vec!["https://app.example.test/signed-out".to_owned()],
        grant_types: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        // Derived from credentials by the repository; ignored on write.
        token_endpoint_auth_methods: Vec::new(),
        allow_public_client_flow: false,
        require_pushed_authorization_requests: false,
        skip_consent: false,
        cors_enabled: true,
        oauth_version: None,
        access_token_format: None,
        include_scoped_claims_in_id_token: false,
        include_scoped_claims_in_access_token: false,
    }
}

/// Insert one live issued artifact and return its OID.
async fn issued_artifact(db: &DatabaseConnection, client: Uuid) -> Uuid {
    let oid = Uuid::new_v4();
    sql(db, &format!(
        "INSERT INTO client_authorization(oid,client_id,type,data,expires_at)
         SELECT '{oid}',id,'access_token','{{}}'::jsonb,now()+interval '1 hour' FROM client WHERE oid='{client}'"
    )).await;
    oid
}

/// Insert one live pending authorization-flow artifact and return its OID.
async fn pending_artifact(db: &DatabaseConnection, client: Uuid) -> Uuid {
    let oid = Uuid::new_v4();
    sql(db, &format!(
        "INSERT INTO client_authorization(oid,client_id,type,data,expires_at)
         SELECT '{oid}',id,'authorization_code','{{}}'::jsonb,now()+interval '10 minutes' FROM client WHERE oid='{client}'"
    )).await;
    oid
}

async fn withdrawn(db: &DatabaseConnection, artifact: Uuid) -> bool {
    scalar::<bool>(
        db,
        &format!(
            "SELECT (revoked_at IS NOT NULL AND data->>'_authority_withdrawn' = 'true') AS value
         FROM client_authorization WHERE oid='{artifact}'"
        ),
    )
    .await
}

async fn audit_count(db: &DatabaseConnection, action: AuditAction, target: Uuid) -> i64 {
    scalar::<i64>(db, &format!(
        "SELECT count(*)::bigint AS value FROM audit WHERE action='{action}' AND target_oid='{target}'"
    )).await
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_client_management_rechecks_authority_and_withdraws_on_boundary_changes() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;
        let authority = machine(&db, &[
            ManagementScope::ClientsWrite,
            ManagementScope::ClientsDelete,
            ManagementScope::ClientCredentialsWrite,
        ]).await;
        let repo = PgClientRepository::new(db.clone());
        let creds = PgClientCredentialRepository::new(db.clone());

        // Create: protocol rows, derived CORS origin and audit in one change.
        let created = repo.create_client(CreateClientTransaction {
            client_oid: ClientOid::generate(),
            name: "Orders".to_owned(),
            description: String::new(),
            names: Vec::new(),
            descriptions: Vec::new(),
            settings: web_settings("https://app.example.test/callback"),
            authority: authority.clone(),
        }).await.unwrap();
        assert!(created.client().enabled && !created.client().built_in);
        assert_eq!(created.platforms()[0].redirect_uris, ["https://app.example.test/callback"]);
        assert_eq!(created.cors_origins(), ["https://app.example.test"]);
        assert_eq!(audit_count(&db, AuditAction::ClientCreate, created.client().oid.as_uuid()).await, 1);
        assert!(repo.find_by_oid(created.client().oid).await.unwrap().is_some());

        // A display edit or additive redirect URI keeps both pending flows and
        // issued access tokens; removing a redirect URI cancels pending flows
        // without revoking already-issued access tokens.
        let artifact = issued_artifact(&db, created.client().oid.as_uuid()).await;
        let pending = pending_artifact(&db, created.client().oid.as_uuid()).await;
        let renamed = repo.update_client(UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: created.client().version,
            name: Some("Orders portal".to_owned()),
            description: None, names: None, descriptions: None, settings: None, advanced: None,
            authority: authority.clone(),
        }).await.unwrap();
        assert_ne!(renamed.client().version, created.client().version);
        assert!(!withdrawn(&db, artifact).await);
        assert!(!withdrawn(&db, pending).await);

        let stale = repo.update_client(UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: created.client().version,
            name: Some("Lost update".to_owned()),
            description: None, names: None, descriptions: None, settings: None, advanced: None,
            authority: authority.clone(),
        }).await.unwrap_err();
        assert!(matches!(stale, ClientRepositoryError::VersionConflict { current_version } if current_version == renamed.client().version));

        let mut added_settings = web_settings("https://app.example.test/callback");
        added_settings.platforms[0]
            .redirect_uris
            .push("https://portal.example.test/callback".to_owned());
        let widened = repo.update_client(UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: renamed.client().version,
            name: None, description: None, names: None, descriptions: None,
            settings: Some(added_settings),
            advanced: None,
            authority: authority.clone(),
        }).await.unwrap();
        assert!(!withdrawn(&db, artifact).await);
        assert!(!withdrawn(&db, pending).await);

        let moved = repo.update_client(UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: widened.client().version,
            name: None, description: None, names: None, descriptions: None,
            settings: Some(web_settings("https://portal.example.test/callback")),
            advanced: None,
            authority: authority.clone(),
        }).await.unwrap();
        assert!(!withdrawn(&db, artifact).await);
        assert!(withdrawn(&db, pending).await);
        assert_eq!(moved.cors_origins(), ["https://portal.example.test"]);

        // Disabling hides the client from every protocol lookup and withdraws;
        // enabling again never revives what was withdrawn.
        let later = issued_artifact(&db, created.client().oid.as_uuid()).await;
        let disabled = repo.set_client_enabled(ClientStateTransaction {
            client_oid: created.client().oid,
            expected_version: moved.client().version,
            authority: authority.clone(),
        }, false).await.unwrap();
        assert!(!disabled.client().enabled);
        assert!(repo.find_by_oid(created.client().oid).await.unwrap().is_none());
        assert!(withdrawn(&db, later).await);
        let enabled = repo.set_client_enabled(ClientStateTransaction {
            client_oid: created.client().oid,
            expected_version: disabled.client().version,
            authority: authority.clone(),
        }, true).await.unwrap();
        assert!(enabled.client().enabled);
        assert!(repo.find_by_oid(created.client().oid).await.unwrap().is_some());
        assert!(withdrawn(&db, later).await);

        // A write is limited by what the issuing client holds now, and works
        // again once the scope is assigned again.
        let rename = |version: Uuid| repo.update_client(UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: version,
            name: Some("Orders desk".to_owned()),
            description: None, names: None, descriptions: None, settings: None, advanced: None,
            authority: authority.clone(),
        });
        let scope_rows = format!("client_id=(SELECT id FROM client WHERE oid='{}')", authority.client_oid.as_uuid());
        sql(&db, &format!("UPDATE client_scope SET client_granted=false WHERE {scope_rows}")).await;
        assert!(matches!(
            rename(enabled.client().version).await,
            Err(ClientRepositoryError::Authorization(_))
        ));
        sql(&db, &format!("UPDATE client_scope SET client_granted=true WHERE {scope_rows}")).await;
        let enabled = rename(enabled.client().version).await.unwrap();

        // Human-only operations reject a machine principal even when the
        // scope row exists, and change nothing.
        let denied = repo.delete_client(ClientStateTransaction {
            client_oid: created.client().oid,
            expected_version: enabled.client().version,
            authority: authority.clone(),
        }).await.unwrap_err();
        assert!(matches!(denied, ClientRepositoryError::Authorization(_)), "{denied:?}");
        let denied = creds.create_secret(CreateClientSecretTransaction {
            client_oid: created.client().oid,
            expected_version: enabled.client().version,
            replaces: None,
            secret: new_secret(),
            authority: authority.clone(),
        }).await.unwrap_err();
        assert!(matches!(denied, ClientRepositoryError::Authorization(_)), "{denied:?}");
        assert_eq!(repo.find_client(created.client().oid).await.unwrap().unwrap().client().version, enabled.client().version);
        assert!(creds.list_summaries(created.client().oid).await.unwrap().is_empty());

        // Built-in clients are protected from every write.
        sql(&db, &format!("UPDATE client SET built_in=true WHERE oid='{}'", created.client().oid.as_uuid())).await;
        let protected = repo.set_client_enabled(ClientStateTransaction {
            client_oid: created.client().oid,
            expected_version: enabled.client().version,
            authority: authority.clone(),
        }, false).await.unwrap_err();
        assert!(matches!(protected, ClientRepositoryError::BuiltInProtected));

        // Losing the granted scope fails the live recheck despite the token scopes.
        sql(&db, &format!(
            "UPDATE client_scope SET client_granted=false WHERE client_id=(SELECT id FROM client WHERE oid='{}')",
            authority.client_oid.as_uuid()
        )).await;
        let revoked = repo.create_client(CreateClientTransaction {
            client_oid: ClientOid::generate(),
            name: "Rejected".to_owned(),
            description: String::new(),
            names: Vec::new(),
            descriptions: Vec::new(),
            settings: web_settings("https://other.example.test/callback"),
            authority,
        }).await.unwrap_err();
        assert!(matches!(revoked, ClientRepositoryError::Authorization(_)), "{revoked:?}");
        let missing = repo.find_client(ClientOid::generate()).await.unwrap();
        assert!(missing.is_none());
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_client_advanced_settings_withdraw_only_on_semantic_boundary_changes() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let authority = machine(&db, &[ManagementScope::ClientsWrite]).await;
        let repo = PgClientRepository::new(db.clone());
        let created = repo
            .create_client(CreateClientTransaction {
                client_oid: ClientOid::generate(),
                name: "Advanced".to_owned(),
                description: String::new(),
                names: Vec::new(),
                descriptions: Vec::new(),
                settings: web_settings("https://app.example.test/callback"),
                authority: authority.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            created.advanced_settings(),
            ClientAdvancedSettings::default()
        );
        let update = |version: Uuid, advanced: ClientAdvancedSettings| UpdateClientTransaction {
            client_oid: created.client().oid,
            expected_version: version,
            name: None,
            description: None,
            names: None,
            descriptions: None,
            settings: None,
            advanced: Some(advanced),
            authority: authority.clone(),
        };

        // Application links are display metadata: saved, audited, no withdrawal.
        let artifact = issued_artifact(&db, created.client().oid.as_uuid()).await;
        let links = ClientAdvancedSettings {
            logo_uri: Some("https://cdn.example.test/logo.png".to_owned()),
            // A bare host reads back with a trailing slash; equal on resave.
            client_uri: Some("https://app.example.test".to_owned()),
            contacts: vec!["ops@example.test".to_owned()],
            ..Default::default()
        };
        let linked = repo
            .update_client(update(created.client().version, links.clone()))
            .await
            .unwrap();
        let linked_advanced = linked.advanced_settings();
        assert_eq!(
            linked_advanced.logo_uri.as_deref(),
            Some("https://cdn.example.test/logo.png")
        );
        assert_eq!(
            linked_advanced.client_uri.as_deref(),
            Some("https://app.example.test/")
        );
        assert_eq!(linked_advanced.contacts, ["ops@example.test"]);
        assert!(!withdrawn(&db, artifact).await);
        assert_eq!(
            audit_count(
                &db,
                AuditAction::ClientUpdate,
                created.client().oid.as_uuid()
            )
            .await,
            1
        );

        // Resaving what was read back, including explicit defaults, changes nothing.
        let resaved = repo
            .update_client(update(linked.client().version, linked_advanced.clone()))
            .await
            .unwrap();
        assert!(!withdrawn(&db, artifact).await);
        assert_eq!(resaved.advanced_settings(), linked_advanced);

        // The access token signing choice lives in the settings document that
        // the protocol settings also write; one update keeps both.
        let signed = repo
            .update_client(UpdateClientTransaction {
                settings: Some(ClientProtocolSettings {
                    access_token_format: Some(AccessTokenFormat::Jwt),
                    ..web_settings("https://app.example.test/callback")
                }),
                ..update(
                    resaved.client().version,
                    ClientAdvancedSettings {
                        access_token_signed_response_algs: vec![
                            "ES256".to_owned(),
                            "ML-DSA-65".to_owned(),
                        ],
                        ..linked_advanced.clone()
                    },
                )
            })
            .await
            .unwrap();
        assert_eq!(
            signed.advanced_settings().access_token_signed_response_algs,
            ["ES256", "ML-DSA-65"]
        );
        assert_eq!(
            signed.protocol_settings().access_token_format,
            Some(AccessTokenFormat::Jwt)
        );
        assert!(!withdrawn(&db, artifact).await);
        // Clearing it returns the client to following its ID Token.
        let resaved = repo
            .update_client(update(signed.client().version, linked_advanced.clone()))
            .await
            .unwrap();
        assert!(
            resaved
                .advanced_settings()
                .access_token_signed_response_algs
                .is_empty()
        );
        assert_eq!(
            resaved.protocol_settings().access_token_format,
            Some(AccessTokenFormat::Jwt)
        );

        // The runtime sees the authentication requirements; tightening request
        // rules cancels pending flows while keeping issued access tokens live.
        let pending = pending_artifact(&db, created.client().oid.as_uuid()).await;
        let required = ClientAdvancedSettings {
            default_max_age: Some(300),
            require_auth_time: true,
            default_acr_values: vec!["aal2".to_owned()],
            backchannel_logout_uri: Some("https://app.example.test/backchannel".to_owned()),
            backchannel_logout_session_required: true,
            // An ordered preference: the runtime tries PS256 before ES256.
            id_token_signed_response_algs: vec!["PS256".to_owned(), "ES256".to_owned()],
            request_object_signing_algs: vec!["ES256".to_owned(), "RS256".to_owned()],
            ..resaved.advanced_settings()
        };
        let stricter = repo
            .update_client(update(resaved.client().version, required))
            .await
            .unwrap();
        assert!(!withdrawn(&db, artifact).await);
        assert!(withdrawn(&db, pending).await);
        let runtime = repo
            .find_by_oid(created.client().oid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runtime.metadata().default_max_age, Some(300));
        assert_eq!(
            runtime
                .metadata()
                .id_token_signed_response_algs
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["PS256", "ES256"]
        );
        assert_eq!(
            stricter.advanced_settings().request_object_signing_algs,
            ["ES256", "RS256"]
        );
        assert_eq!(runtime.metadata().require_auth_time, Some(true));
        assert_eq!(
            runtime
                .metadata()
                .backchannel_logout_uri
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("https://app.example.test/backchannel")
        );

        // Moving a pairwise sector moves every subject, so it withdraws even
        // though the compared settings do not cover the sector itself.
        let pairwise = repo
            .update_client(update(
                stricter.client().version,
                ClientAdvancedSettings {
                    subject_type: SubjectType::Pairwise,
                    ..stricter.advanced_settings()
                },
            ))
            .await
            .unwrap();
        let before_sector = issued_artifact(&db, created.client().oid.as_uuid()).await;
        let sectored = repo
            .update_client(update(
                pairwise.client().version,
                ClientAdvancedSettings {
                    sector_identifier_uri: Some(
                        "https://sector.example.test/redirects.json".to_owned(),
                    ),
                    ..pairwise.advanced_settings()
                },
            ))
            .await
            .unwrap();
        assert!(withdrawn(&db, before_sector).await);
        assert_eq!(
            sectored.advanced_settings().subject_type,
            SubjectType::Pairwise
        );

        // A stale version is rejected without writing.
        let stale = repo
            .update_client(update(
                pairwise.client().version,
                ClientAdvancedSettings::default(),
            ))
            .await
            .unwrap_err();
        assert!(matches!(
            stale,
            ClientRepositoryError::VersionConflict { .. }
        ));

        // An audit failure rolls the metadata change back.
        let target = created.client().oid.as_uuid();
        sql(
            &db,
            &format!(
                "ALTER TABLE audit ADD CONSTRAINT client_test_audit_failure
               CHECK (target_oid IS DISTINCT FROM '{target}') NOT VALID"
            ),
        )
        .await;
        let failed = repo
            .update_client(update(
                sectored.client().version,
                ClientAdvancedSettings {
                    logo_uri: Some("https://cdn.example.test/other.png".to_owned()),
                    ..sectored.advanced_settings()
                },
            ))
            .await;
        assert!(failed.is_err());
        sql(
            &db,
            "ALTER TABLE audit DROP CONSTRAINT client_test_audit_failure",
        )
        .await;
        let unchanged = repo
            .find_client(created.client().oid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.client().version, sectored.client().version);
        assert_eq!(unchanged.advanced_settings(), sectored.advanced_settings());
    })
    .await;
}

async fn assigned_codes(db: &DatabaseConnection, client: Uuid) -> Vec<String> {
    db.query_all_raw(Statement::from_string(
        DbBackend::Postgres,
        format!(
            "SELECT s.code FROM client_scope cs JOIN scope s ON s.id=cs.scope_id
             JOIN client c ON c.id=cs.client_id WHERE c.oid='{client}' ORDER BY s.code"
        ),
    ))
    .await
    .unwrap()
    .into_iter()
    .map(|row| row.try_get::<String>("", "code").unwrap())
    .collect()
}

async fn scope_oid(db: &DatabaseConnection, code: &str) -> ScopeOid {
    ScopeOid::from_uuid(
        scalar::<Uuid>(
            db,
            &format!("SELECT oid AS value FROM scope WHERE code='{code}'"),
        )
        .await,
    )
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_client_protocol_scopes_default_on_create_and_replace_with_the_full_set() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;
        let authority = machine(&db, &[ManagementScope::ClientsWrite]).await;
        let clients = PgClientRepository::new(db.clone());
        let rbac = PgResourceRepository::new(db.clone());

        // An interactive client can sign users in from the start; a machine
        // client starts with no protocol scopes.
        let web = clients.create_client(CreateClientTransaction {
            client_oid: ClientOid::generate(),
            name: "Portal".to_owned(),
            description: String::new(), names: Vec::new(), descriptions: Vec::new(),
            settings: web_settings("https://portal.example.test/callback"),
            authority: authority.clone(),
        }).await.unwrap();
        assert_eq!(assigned_codes(&db, web.client().oid.as_uuid()).await, ["email", "offline_access", "openid", "profile"]);
        let worker = clients.create_client(CreateClientTransaction {
            client_oid: ClientOid::generate(),
            name: "Worker".to_owned(),
            description: String::new(), names: Vec::new(), descriptions: Vec::new(),
            settings: ClientProtocolSettings {
                platforms: Vec::new(),
                post_logout_redirect_uris: Vec::new(),
                grant_types: vec![GrantType::ClientCredentials],
                cors_enabled: false,
                ..web_settings("https://unused.example.test/callback")
            },
            authority: authority.clone(),
        }).await.unwrap();
        assert!(assigned_codes(&db, worker.client().oid.as_uuid()).await.is_empty());

        // The submitted list replaces protocol scopes as well.
        let artifact = issued_artifact(&db, web.client().oid.as_uuid()).await;
        let openid = scope_oid(&db, "openid").await;
        let replaced = rbac.set_client_scopes(SetClientScopesTransaction {
            client_oid: web.client().oid,
            scopes: vec![ClientScopeAssignment { scope_oid: openid, client_granted: false }],
            expected_version: web.client().version,
            authority: authority.clone(),
        }).await.unwrap();
        assert_eq!(assigned_codes(&db, web.client().oid.as_uuid()).await, ["openid"]);
        // The ceiling applies whenever a credential is used, so nothing is withdrawn.
        assert!(!withdrawn(&db, artifact).await);
        assert_eq!(audit_count(&db, AuditAction::ClientScopeUpdate, web.client().oid.as_uuid()).await, 1);

        // A protocol scope is never held by the client itself; the rejected
        // change leaves the assignment and version untouched.
        let rejected = rbac.set_client_scopes(SetClientScopesTransaction {
            client_oid: web.client().oid,
            scopes: vec![ClientScopeAssignment { scope_oid: openid, client_granted: true }],
            expected_version: replaced.version,
            authority,
        }).await.unwrap_err();
        assert!(matches!(rejected, AuthorizationRepositoryError::ClientGrantNotAllowed { ref scope } if scope == "openid"), "{rejected:?}");
        assert_eq!(assigned_codes(&db, web.client().oid.as_uuid()).await, ["openid"]);
        assert_eq!(clients.find_client(web.client().oid).await.unwrap().unwrap().client().version, replaced.version);
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_seed_removes_retired_management_scopes_and_their_relations() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        // A database seeded before the retirement still holds the definition,
        // a custom role permission and a client assignment for it.
        sql(&db, r#"
            INSERT INTO scope(oid,resource_id,code,name,names,description,descriptions,built_in,enabled,version)
                SELECT gen_random_uuid(),resource_id,'management.administrator.read','Read administrators','{}'::jsonb,'','{}'::jsonb,true,true,gen_random_uuid()
                FROM scope WHERE code='user.read';
            INSERT INTO "role"(oid,name,names,description,descriptions,built_in,enabled,version)
                VALUES(gen_random_uuid(),'Auditors','{}'::jsonb,'','{}'::jsonb,false,true,gen_random_uuid());
            INSERT INTO role_permission(oid,role_id,scope_id)
                SELECT gen_random_uuid(),r.id,s.id FROM "role" r, scope s
                WHERE r.name='Auditors' AND s.code='management.administrator.read';
            INSERT INTO client(oid,name,protocol) VALUES(gen_random_uuid(),'legacy','openid_connect');
            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,false FROM client c, scope s
                WHERE c.name='legacy' AND s.code='management.administrator.read';
        "#).await;
        let before = scalar::<Uuid>(&db, "SELECT version AS value FROM \"role\" WHERE name='Auditors'").await;

        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();

        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM scope WHERE code='management.administrator.read'").await, 0);
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id WHERE r.name='Auditors'").await, 0);
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id WHERE c.name='legacy'").await, 0);
        assert_ne!(scalar::<Uuid>(&db, "SELECT version AS value FROM \"role\" WHERE name='Auditors'").await, before);
        // Running the seed again is a no-op.
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_seed_renames_prefixed_scopes_in_place_and_withdraws_old_credentials() {
    isolated(|db| async move {
        let run = || async {
            seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
                .await
                .unwrap();
        };
        run().await;
        // Put the catalog back under its former codes: management scopes carried a
        // prefix and `user.read` was the self-service scope.
        sql(&db, r#"
            UPDATE scope SET code='management.'||code, oid=gen_random_uuid()
                WHERE built_in AND resource_id IS NOT NULL AND code NOT LIKE 'self.%';
            UPDATE scope SET code=v.old FROM (VALUES
                ('self.read','user.read'),('self.write','user.write'),
                ('self.session.read','session.read'),('self.session.revoke','session.revoke'),
                ('self.password.change','password.change')
            ) AS v(new,old) WHERE scope.code=v.new;
            INSERT INTO client(oid,name,protocol) VALUES(gen_random_uuid(),'self-service','openid_connect'),
                (gen_random_uuid(),'machine','openid_connect');
            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,false FROM client c, scope s WHERE c.name='self-service' AND s.code='user.read';
            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,true FROM client c, scope s WHERE c.name='machine' AND s.code='management.user.read';
            INSERT INTO "role"(oid,name,names,description,descriptions,built_in,enabled,version)
                VALUES(gen_random_uuid(),'Readers','{}'::jsonb,'','{}'::jsonb,false,true,gen_random_uuid());
            INSERT INTO role_permission(oid,role_id,scope_id)
                SELECT gen_random_uuid(),r.id,s.id FROM "role" r, scope s WHERE r.name='Readers' AND s.code='management.user.read';
            INSERT INTO client_authorization(oid,client_id,type,data,expires_at)
                SELECT gen_random_uuid(),c.id,v.type,'{"scope":"user.read"}'::jsonb,now()+interval '1 hour'
                FROM client c, (VALUES ('access_token'),('registration_access_token')) AS v(type)
                WHERE c.name='self-service';
        "#).await;
        let scope_ids = "SELECT string_agg(id::text, ',' ORDER BY id) AS value FROM scope";
        let before = scalar::<String>(&db, scope_ids).await;

        run().await;

        // Rows moved in place, so nothing attached to them changed hands.
        assert_eq!(scalar::<String>(&db, scope_ids).await, before);
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM scope WHERE code LIKE 'management.%' OR code IN ('session.revoke','password.change')").await, 0);
        let assigned = |client: &'static str| {
            let db = &db;
            async move {
                scalar::<String>(db, &format!("SELECT string_agg(s.code||':'||cs.client_granted, ',') AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id JOIN scope s ON s.id=cs.scope_id WHERE c.name='{client}'")).await
            }
        };
        assert_eq!(assigned("self-service").await, "self.read:false");
        assert_eq!(assigned("machine").await, "user.read:true");
        assert_eq!(scalar::<String>(&db, "SELECT string_agg(s.code, ',') AS value FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id JOIN scope s ON s.id=rp.scope_id WHERE r.name='Readers'").await, "user.read");

        // A token that recorded the former self-service `user.read` must not come
        // to read every user.
        let live = "SELECT string_agg(type::text, ',') AS value FROM client_authorization WHERE revoked_at IS NULL";
        assert_eq!(scalar::<String>(&db, live).await, "registration_access_token");

        // Under the current codes the seed leaves scopes and credentials alone.
        sql(&db, "UPDATE client_authorization SET revoked_at=NULL").await;
        run().await;
        assert_eq!(scalar::<String>(&db, scope_ids).await, before);
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM client_authorization WHERE revoked_at IS NULL").await, 2);
        assert_eq!(assigned("self-service").await, "self.read:false");
        assert_eq!(assigned("machine").await, "user.read:true");
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_seed_reconciles_renamed_scopes_presets_and_built_in_clients() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;

        let owner_role_oid = identity_domain::authorization::OWNER_PRESET.role_oid.as_uuid();
        let owner_group_oid = identity_domain::authorization::OWNER_PRESET.group_oid.as_uuid();
        let admin_role_oid = identity_domain::authorization::ADMIN_PRESET.role_oid.as_uuid();
        let admin_group_oid = identity_domain::authorization::ADMIN_PRESET.group_oid.as_uuid();
        let viewer_role_oid = identity_domain::authorization::VIEWER_PRESET.role_oid.as_uuid();

        sql(&db, &format!(r#"
            INSERT INTO "user"(oid,name,name_normalized,email,email_normalized,email_verified)
                VALUES(gen_random_uuid(),'bob','bob','bob@example.test','bob@example.test',true);
            INSERT INTO group_membership(oid,group_id,user_id,reason,enabled)
                SELECT gen_random_uuid(),g.id,u.id,'',true
                FROM user_group g, "user" u
                WHERE g.oid='{owner_group_oid}' AND u.name='owner';
            INSERT INTO group_membership(oid,group_id,user_id,reason,enabled,revoked_at)
                SELECT gen_random_uuid(),g.id,u.id,'revoked',false,now()
                FROM user_group g, "user" u
                WHERE g.oid='{admin_group_oid}' AND u.name='bob';

            INSERT INTO scope(oid,resource_id,code,name,names,description,descriptions,built_in,enabled,version)
            SELECT gen_random_uuid(),res.resource_id,legacy.code,legacy.code,'{{}}'::jsonb,'','{{}}'::jsonb,true,true,gen_random_uuid()
            FROM (SELECT DISTINCT resource_id FROM scope WHERE built_in=true AND code='user.read') res
            CROSS JOIN (VALUES
                ('account.read'),
                ('account.update'),
                ('management.user.create'),
                ('management.group_membership.read'),
                ('management.group_membership.write'),
                ('management.group_role.read'),
                ('management.permission.read')
            ) AS legacy(code);

            INSERT INTO "role"(oid,name,names,description,descriptions,built_in,enabled,version)
                VALUES(gen_random_uuid(),'LegacyEditors','{{}}'::jsonb,'','{{}}'::jsonb,false,true,gen_random_uuid());
            INSERT INTO role_permission(oid,role_id,scope_id)
                SELECT gen_random_uuid(),r.id,s.id FROM "role" r, scope s
                WHERE r.name='LegacyEditors'
                  AND s.code IN (
                      'management.user.create',
                      'management.group_membership.read',
                      'management.group_membership.write',
                      'management.group_role.read',
                      'management.permission.read'
                  );

            INSERT INTO client(oid,name,protocol,built_in)
                VALUES(gen_random_uuid(),'legacy-app','openid_connect',false),
                      (gen_random_uuid(),'Login','openid_connect',true),
                      (gen_random_uuid(),'Console','openid_connect',true);

            UPDATE setting SET value = to_jsonb(c.oid::text)
                FROM client c WHERE setting.key = 'app.login_client_id' AND c.name = 'Login';
            UPDATE setting SET value = to_jsonb(c.oid::text)
                FROM client c WHERE setting.key = 'app.console_client_id' AND c.name = 'Console';

            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,v.granted
                FROM client c
                JOIN (VALUES
                    ('account.read', true),
                    ('account.update', false),
                    ('management.group_membership.read', true),
                    ('management.group_membership.write', true),
                    ('management.user.create', true)
                ) AS v(code, granted) ON true
                JOIN scope s ON s.code=v.code
                WHERE c.name='legacy-app';

            INSERT INTO user_client_consent(user_id,client_id,scope_id)
                SELECT u.id,c.id,s.id
                FROM "user" u, client c, scope s
                WHERE u.name='owner' AND c.name='legacy-app'
                  AND s.code IN ('account.read','management.group_membership.read');

            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,false FROM client c, scope s
                WHERE c.name='Login' AND s.code IN ('account.read','account.update');
            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,false FROM client c, scope s
                WHERE c.name='Console' AND s.code IN ('account.read','management.user.create');

            DELETE FROM role_permission rp
                USING "role" r, scope s
                WHERE rp.role_id=r.id AND rp.scope_id=s.id
                  AND r.oid='{owner_role_oid}' AND s.code='setting.protocol.write';
            UPDATE scope SET enabled=false WHERE built_in=true AND code='user.read';
        "#)).await;

        let legacy_app_oid = scalar::<Uuid>(&db, "SELECT oid AS value FROM client WHERE name='legacy-app'").await;
        let login_oid = scalar::<Uuid>(&db, "SELECT oid AS value FROM client WHERE name='Login'").await;
        let console_oid = scalar::<Uuid>(&db, "SELECT oid AS value FROM client WHERE name='Console'").await;

        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();

        assert_eq!(
            scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM scope WHERE code IN ('account.read','account.update','management.user.create','management.group_membership.read','management.group_membership.write','management.group_role.read','management.permission.read')").await,
            0
        );
        assert!(scalar::<bool>(&db, "SELECT enabled AS value FROM scope WHERE built_in=true AND code='user.read'").await);

        let role_codes = db
            .query_all_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT s.code AS code FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id JOIN scope s ON s.id=rp.scope_id WHERE r.name='LegacyEditors' ORDER BY s.code".to_owned(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "code").unwrap())
            .collect::<Vec<_>>();
        assert_eq!(role_codes, vec!["group_member.read", "group_member.write"]);

        let legacy_client_scopes = db
            .query_all_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT s.code AS code, cs.client_granted AS granted FROM client_scope cs JOIN client c ON c.id=cs.client_id JOIN scope s ON s.id=cs.scope_id WHERE c.name='legacy-app' ORDER BY s.code".to_owned(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| (row.try_get::<String>("", "code").unwrap(), row.try_get::<bool>("", "granted").unwrap()))
            .collect::<Vec<_>>();
        assert_eq!(
            legacy_client_scopes,
            vec![
                ("group_member.read".to_owned(), true),
                ("group_member.write".to_owned(), false),
                ("self.read".to_owned(), false),
                ("self.write".to_owned(), false),
            ]
        );

        let consent_codes = db
            .query_all_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT s.code AS code FROM user_client_consent ucc JOIN \"user\" u ON u.id=ucc.user_id JOIN client c ON c.id=ucc.client_id JOIN scope s ON s.id=ucc.scope_id WHERE u.name='owner' AND c.name='legacy-app' ORDER BY s.code".to_owned(),
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get::<String>("", "code").unwrap())
            .collect::<Vec<_>>();
        assert_eq!(consent_codes, vec!["group_member.read", "self.read"]);

        assert!(audit_count(&db, AuditAction::ClientScopeUpdate, legacy_app_oid).await >= 1);
        assert!(audit_count(&db, AuditAction::ClientUpdate, login_oid).await >= 1);
        // Console reconciliation may change its scopes, its settings, or both.
        assert!(
            audit_count(&db, AuditAction::ClientUpdate, console_oid).await
                + audit_count(&db, AuditAction::ClientScopeUpdate, console_oid).await
                >= 1
        );

        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id WHERE r.oid='{owner_role_oid}'")).await, 35);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id WHERE r.oid='{admin_role_oid}'")).await, 26);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM role_permission rp JOIN \"role\" r ON r.id=rp.role_id WHERE r.oid='{viewer_role_oid}'")).await, 14);

        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM group_membership gm JOIN user_group g ON g.id=gm.group_id JOIN \"user\" u ON u.id=gm.user_id WHERE g.oid='{owner_group_oid}' AND u.name='owner' AND gm.enabled=true AND gm.revoked_at IS NULL")).await, 1);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM group_membership gm JOIN user_group g ON g.id=gm.group_id JOIN \"user\" u ON u.id=gm.user_id WHERE g.oid='{admin_group_oid}' AND u.name='bob' AND gm.enabled=true AND gm.revoked_at IS NULL")).await, 0);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM group_membership gm JOIN user_group g ON g.id=gm.group_id JOIN \"user\" u ON u.id=gm.user_id WHERE g.oid='{admin_group_oid}' AND u.name='bob' AND gm.enabled=false AND gm.revoked_at IS NOT NULL")).await, 1);

        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id WHERE c.oid='{login_oid}'")).await, 9);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id JOIN scope s ON s.id=cs.scope_id WHERE c.oid='{login_oid}' AND s.code IN ('self.read','self.write')")).await, 2);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id WHERE c.oid='{console_oid}'")).await, 39);
        assert_eq!(scalar::<i64>(&db, &format!("SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id JOIN scope s ON s.id=cs.scope_id WHERE c.oid='{console_oid}' AND s.resource_id IS NOT NULL")).await, 36);

        let role_ver = scalar::<Uuid>(&db, "SELECT version AS value FROM \"role\" WHERE name='LegacyEditors'").await;
        let app_ver = scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{legacy_app_oid}'")).await;
        let login_ver = scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{login_oid}'")).await;
        let console_ver = scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{console_oid}'")).await;

        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();

        assert_eq!(scalar::<Uuid>(&db, "SELECT version AS value FROM \"role\" WHERE name='LegacyEditors'").await, role_ver);
        assert_eq!(scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{legacy_app_oid}'")).await, app_ver);
        assert_eq!(scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{login_oid}'")).await, login_ver);
        assert_eq!(scalar::<Uuid>(&db, &format!("SELECT version AS value FROM client WHERE oid='{console_oid}'")).await, console_ver);
    }).await;
}

/// The recoverable owner acting through an issuing client with a fresh AAL2
/// sign-in, which credential writes require.
pub(super) async fn administrator(
    db: &DatabaseConnection,
    scopes: &[ManagementScope],
) -> ManagementAuthority {
    let machine = machine(db, scopes).await;
    let user = UserOid::from_uuid(
        scalar::<Uuid>(db, r#"SELECT oid AS value FROM "user" WHERE name='owner'"#).await,
    );
    ManagementAuthority::new(
        ActorContext::for_user(
            user,
            HumanAuthenticationContext::aal2(Some(Timestamp::now())),
            RequestId::new("client-credential-test").unwrap(),
            None,
        ),
        scopes.iter().copied().collect::<BTreeSet<_>>(),
        machine.client_oid,
    )
}

fn new_credential(data: ClientCredentialData) -> NewClientCredential {
    seal_credential(
        &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        ClientCredentialOid::generate(),
        data,
    )
    .unwrap()
}

fn new_secret() -> NewClientSecret {
    let secret = format!("secret-{}", Uuid::new_v4());
    NewClientSecret {
        credential: new_credential(ClientCredentialData::ClientSecret {
            secret: secret.clone(),
        }),
        plaintext: secret,
        lifetime_days: 30,
    }
}

fn public_key() -> ClientCredentialData {
    ClientCredentialData::ClientPublicKey {
        public_key: "-----BEGIN PUBLIC KEY-----\nunused\n-----END PUBLIC KEY-----".to_owned(),
        jwk: None,
    }
}

fn jwks_uri() -> ClientCredentialData {
    ClientCredentialData::ClientJsonWebKeySet {
        jwks_uri: "https://client.example.test/jwks.json".parse().unwrap(),
        last_updated: Timestamp::now(),
        expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        public_keys: Vec::new(),
        jwks: Vec::new(),
    }
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_client_auth_methods_follow_credentials_within_their_limits() {
    use TokenEndpointAuthMethod::{
        ClientSecretBasic, ClientSecretPost, None as NoAuth, PrivateKeyJwt,
    };

    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let authority = administrator(
            &db,
            &[
                ManagementScope::ClientsWrite,
                ManagementScope::ClientCredentialsWrite,
                ManagementScope::ClientCredentialsRevoke,
            ],
        )
        .await;
        let repo = PgClientRepository::new(db.clone());
        let creds = PgClientCredentialRepository::new(db.clone());
        let methods = |oid: ClientOid| {
            let repo = &repo;
            async move {
                repo.find_client(oid)
                    .await
                    .unwrap()
                    .unwrap()
                    .protocol_settings()
                    .token_endpoint_auth_methods
            }
        };

        // Submitted methods are ignored: a new client without credentials and
        // without the public flow cannot authenticate at all.
        let mut settings = web_settings("https://app.example.test/callback");
        settings.token_endpoint_auth_methods = vec![ClientSecretBasic, PrivateKeyJwt];
        let client = repo
            .create_client(CreateClientTransaction {
                client_oid: ClientOid::generate(),
                name: "Payments".to_owned(),
                description: String::new(),
                names: Vec::new(),
                descriptions: Vec::new(),
                settings,
                authority: authority.clone(),
            })
            .await
            .unwrap();
        assert!(
            client
                .protocol_settings()
                .token_endpoint_auth_methods
                .is_empty()
        );
        let oid = client.client().oid;
        let mut version = client.client().version;

        // Each issued secret keeps HTTP Basic and the request body; five is the limit.
        let mut secrets = Vec::new();
        for _ in 0..5 {
            let issued = creds
                .create_secret(CreateClientSecretTransaction {
                    client_oid: oid,
                    expected_version: version,
                    replaces: None,
                    secret: new_secret(),
                    authority: authority.clone(),
                })
                .await
                .unwrap();
            version = issued.client.client().version;
            secrets.push(issued.secret.credential.oid);
        }
        assert_eq!(methods(oid).await, [ClientSecretBasic, ClientSecretPost]);
        let sixth = creds
            .create_secret(CreateClientSecretTransaction {
                client_oid: oid,
                expected_version: version,
                replaces: None,
                secret: new_secret(),
                authority: authority.clone(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(
                sixth,
                ClientRepositoryError::CredentialLimitReached { max: 5 }
            ),
            "{sixth:?}"
        );
        assert_eq!(creds.list_summaries(oid).await.unwrap().len(), 5);

        // Rotation at the limit revokes first, so it still succeeds.
        let rotated = creds
            .create_secret(CreateClientSecretTransaction {
                client_oid: oid,
                expected_version: version,
                replaces: Some(secrets[0]),
                secret: new_secret(),
                authority: authority.clone(),
            })
            .await
            .unwrap();
        version = rotated.client.client().version;

        // A public key adds private_key_jwt; only one JWKS URI may be usable.
        let add = |data: ClientCredentialData, version: Uuid, action: AuditAction| {
            AddClientCredentialTransaction {
                client_oid: oid,
                expected_version: version,
                credential: new_credential(data),
                expires_at: Some(Timestamp::now() + SignedDuration::from_hours(24 * 30)),
                action,
                authority: authority.clone(),
            }
        };
        let key = creds
            .add_credential(add(public_key(), version, AuditAction::ClientPublicKeyAdd))
            .await
            .unwrap();
        version = key.client.client().version;
        assert_eq!(
            key.client.protocol_settings().token_endpoint_auth_methods,
            [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt]
        );
        assert_eq!(
            audit_count(&db, AuditAction::ClientPublicKeyAdd, oid.as_uuid()).await,
            1
        );

        let mut jwks = add(jwks_uri(), version, AuditAction::ClientJwksUriSet);
        jwks.expires_at = None;
        let first = creds.add_credential(jwks.clone()).await.unwrap();
        version = first.client.client().version;
        assert!(first.credential.expires_at.is_none());
        jwks.expected_version = version;
        jwks.credential = new_credential(jwks_uri());
        let second = creds.add_credential(jwks).await.unwrap_err();
        assert!(
            matches!(
                second,
                ClientRepositoryError::CredentialLimitReached { max: 1 }
            ),
            "{second:?}"
        );
        assert_eq!(
            repo.find_client(oid)
                .await
                .unwrap()
                .unwrap()
                .client()
                .version,
            version
        );

        // Revoking every key credential removes private_key_jwt; revoked
        // credentials drop out of the listing.
        let revoke = |credential_oid: ClientCredentialOid, version: Uuid| {
            RevokeClientCredentialTransaction {
                client_oid: oid,
                credential_oid,
                expected_version: version,
                authority: authority.clone(),
            }
        };
        let revoked = creds
            .revoke_credential(revoke(key.credential.oid, version))
            .await
            .unwrap();
        version = revoked.client.client().version;
        assert_eq!(
            methods(oid).await,
            [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt]
        );
        let revoked = creds
            .revoke_credential(revoke(first.credential.oid, version))
            .await
            .unwrap();
        version = revoked.client.client().version;
        assert_eq!(methods(oid).await, [ClientSecretBasic, ClientSecretPost]);
        let listed = creds.list_summaries(oid).await.unwrap();
        assert_eq!(listed.len(), 5);
        assert!(
            listed
                .iter()
                .all(|credential| credential.revoked_at.is_none())
        );

        // The public flow switch alone adds or removes `none`.
        let mut public = web_settings("https://app.example.test/callback");
        public.allow_public_client_flow = true;
        let updated = repo
            .update_client(UpdateClientTransaction {
                client_oid: oid,
                expected_version: version,
                name: None,
                description: None,
                names: None,
                descriptions: None,
                settings: Some(public),
                advanced: None,
                authority: authority.clone(),
            })
            .await
            .unwrap();
        assert_eq!(
            updated.protocol_settings().token_endpoint_auth_methods,
            [ClientSecretBasic, ClientSecretPost, NoAuth]
        );
    })
    .await;
}

/// The settings scopes held through `holder`, a role or a client by name.
async fn setting_codes(db: &DatabaseConnection, holder: &str, relation: &str) -> Vec<String> {
    let mut codes = db
        .query_all_raw(Statement::from_string(
        DbBackend::Postgres,
        format!("SELECT s.code AS code FROM {relation} x JOIN \"{holder}\" h ON h.id=x.{holder}_id JOIN scope s ON s.id=x.scope_id WHERE h.name='legacy-settings'"),
    ))
    .await
    .unwrap()
    .into_iter()
    .map(|row| row.try_get::<String>("", "code").unwrap())
    .collect::<Vec<_>>();
    codes.sort();
    codes
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_seed_splits_the_former_settings_scopes_once() {
    isolated(|db| async move {
        let sealer = identity_infrastructure::secret::ephemeral_secret_sealer().unwrap();
        seed::run_all(&db, &sealer).await.unwrap();

        // The catalog as it was before the settings scopes were split.
        sql(&db, r#"
            INSERT INTO scope(oid,resource_id,code,name,names,description,descriptions,built_in,enabled,version)
                SELECT gen_random_uuid(),resource_id,'setting.write','setting.write','{}'::jsonb,'','{}'::jsonb,true,true,gen_random_uuid()
                FROM scope WHERE built_in AND code='setting.read';
            DELETE FROM role_permission WHERE scope_id IN
                (SELECT id FROM scope WHERE built_in AND code LIKE 'setting.%.%');
            DELETE FROM scope WHERE built_in AND code LIKE 'setting.%.%';
            INSERT INTO "role"(oid,name,names,description,descriptions,built_in,enabled,version)
                VALUES(gen_random_uuid(),'legacy-settings','{}'::jsonb,'','{}'::jsonb,false,true,gen_random_uuid());
            INSERT INTO role_permission(oid,role_id,scope_id)
                SELECT gen_random_uuid(),r.id,s.id FROM "role" r, scope s
                WHERE r.name='legacy-settings' AND s.code IN ('setting.read','setting.write');
            INSERT INTO client(oid,name,protocol,built_in)
                VALUES(gen_random_uuid(),'legacy-settings','openid_connect',false);
            INSERT INTO client_scope(client_id,scope_id,client_granted)
                SELECT c.id,s.id,true FROM client c, scope s
                WHERE c.name='legacy-settings' AND s.code='setting.read';
        "#).await;
        seed::run_all(&db, &sealer).await.unwrap();

        assert_eq!(
            setting_codes(&db, "role", "role_permission").await,
            [
                "setting.authentication.write",
                "setting.email.read",
                "setting.email.write",
                "setting.email_template.write",
                "setting.protocol.write",
                "setting.read",
                "setting.session.write",
            ]
        );
        assert_eq!(
            setting_codes(&db, "client", "client_scope").await,
            ["setting.email.read", "setting.read"]
        );
        assert_eq!(
            scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM client_scope cs JOIN client c ON c.id=cs.client_id WHERE c.name='legacy-settings' AND cs.client_granted").await,
            2
        );
        assert_eq!(
            scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM scope WHERE code='setting.write'").await,
            0
        );
        let role = scalar::<Uuid>(&db, "SELECT oid AS value FROM \"role\" WHERE name='legacy-settings'").await;
        assert!(audit_count(&db, AuditAction::RolePermissionUpdate, role).await >= 1);

        // Removing a successor afterwards is an administrator's choice.
        sql(&db, r#"
            DELETE FROM role_permission rp USING "role" r, scope s
                WHERE rp.role_id=r.id AND rp.scope_id=s.id
                  AND r.name='legacy-settings' AND s.code='setting.email.read';
        "#).await;
        seed::run_all(&db, &sealer).await.unwrap();
        assert!(
            !setting_codes(&db, "role", "role_permission")
                .await
                .contains(&"setting.email.read".to_owned())
        );
    })
    .await;
}
