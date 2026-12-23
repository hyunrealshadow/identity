//! PostgreSQL repository behavior checks through public persistence ports.
#[path = "repository_behavior/audit_query.rs"]
mod audit_query;
mod common;
#[path = "repository_behavior/effective_permission_totals.rs"]
mod effective_permission_totals;
#[path = "repository_behavior/secret.rs"]
mod secret;
use common::isolated;
use identity_infrastructure::database::timestamp::DbTimestamp;

use identity_application::{
    openid_connect::settings::{DynamicRegistrationSettings, OpenIdConnectSettings},
    setting::{AppSettings, SettingChanges},
};
use identity_domain::{
    authentication::{
        SessionOid,
        repository::{SessionPageDirection, SessionRepository},
    },
    authorization::{
        AuthorityQueryRepository, GroupFilter, GroupRepository, ManagementScope, ResourceOid,
        ResourceRepository, RoleFilter, RoleOid, RoleOrder, RoleQuery, RoleRepository, ScopeFilter,
        ScopeOid, ScopeOrder, ScopeQuery,
    },
    client::{ClientCredentialRepository, ClientCredentialType, ClientOid},
    oauth_grant::{
        AccessTokenData, AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationOid,
        DeviceAuthorizationApproval, DeviceAuthorizationRequestData, DeviceConsumeOutcome,
        DeviceRequestStatus, GrantArtifactRepository, PreparedAuthorizationRecord,
        RefreshTokenData, UserConsentRepository,
    },
    pagination::{PageDirection, PageWindow},
    user::{
        MfaMethod, UserOid,
        repository::{UserIdentifierUpdate, UserProfilePatch},
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use identity_infrastructure::database::{
    repository,
    repository::{
        authentication::PgSessionRepository,
        authorization::{
            PgAuthorityQueryRepository, PgGroupRepository, PgResourceRepository, PgRoleRepository,
        },
        client::PgClientCredentialRepository,
        oauth_grant::{PgGrantArtifactRepository, PgUserConsentRepository},
        setting::{read_section, write_settings},
        user::PgUserRepository,
    },
};

async fn sql(db: &DatabaseConnection, sql: &str) {
    db.execute_unprepared(sql).await.unwrap();
}

async fn row(db: &DatabaseConnection, sql: &str) -> sea_orm::QueryResult {
    db.query_one_raw(Statement::from_string(DbBackend::Postgres, sql.to_owned()))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_device_token_set_is_committed_once_under_concurrent_redemption() {
    isolated(|db| async move {
        let (_, owner) = user(&db, "device-owner").await;
        let (_, app) = client(&db, "device-app").await;
        let relation = ClientAuthorizationOid::generate();
        let owner_oid = UserOid::from_uuid(owner);
        let repo = PgGrantArtifactRepository::new(db.clone());
        let request = repo
            .create_device_request(
                ClientOid::from_uuid(app),
                DeviceAuthorizationRequestData {
                    resources: Vec::new(),
                    scope: "openid offline_access".to_owned(),
                    device_code_digest: "device-digest".to_owned(),
                    claimed_login_oid: None,
                    user_code: "ABCDEFGH".to_owned(),
                    user_code_display: "ABCD-EFGH".to_owned(),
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
                Timestamp::now() + SignedDuration::from_mins(5),
            )
            .await
            .unwrap();
        let approval = DeviceAuthorizationApproval {
            user_oid: owner_oid,
            approved_scope: "openid offline_access".to_owned(),
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            device_authorization_oid: relation,
        };
        assert_eq!(repo.approve_device_request(request.oid, approval, Timestamp::now()).await.unwrap(), Some(relation));
        let records = vec![
            PreparedAuthorizationRecord {
                oid: ClientAuthorizationOid::generate(),
                data: ClientAuthorizationData::AccessToken(AccessTokenData {
                    resources: Vec::new(),
                    scope: "openid offline_access".to_owned(),
                    user_oid: Some(owner_oid),
                    principal: AccessTokenPrincipal::User,
                    session_oid: None,
                    protected_session_id: None,
                    authorization_code_oid: None,
                    refresh_token_oid: None,
                    device_authorization_oid: Some(relation),
                    client_authentication_mode: None,
                    claims: None,
                    auth_time: Some(1_700_000_000),
                    acr: Some(identity_domain::authentication::AuthenticationContextClass::MultiFactor),
                    amr: vec!["pwd".to_owned(), "otp".to_owned()],
                }),
                expires_at: Timestamp::now() + SignedDuration::from_mins(5),
            },
            PreparedAuthorizationRecord {
                oid: ClientAuthorizationOid::generate(),
                data: ClientAuthorizationData::RefreshToken(RefreshTokenData {
                    resources: Vec::new(),
                    scope: "openid offline_access".to_owned(),
                    user_oid: owner_oid,
                    session_oid: None,
                    protected_session_id: None,
                    auth_time: None,
                    acr: None,
                    amr: Vec::new(),
                    acr_values: Vec::new(),
                    rotated_from: None,
                    authorization_code_oid: None,
                    device_authorization_oid: Some(relation),
                    client_authentication_mode: None,
                }),
                expires_at: Timestamp::now() + SignedDuration::from_hours(24),
            },
        ];
        let (first, second) = tokio::join!(
            repo.consume_device_request_with_tokens(request.oid, records.clone(), Timestamp::now()),
            repo.consume_device_request_with_tokens(request.oid, records.clone(), Timestamp::now()),
        );
        let outcomes = [first.unwrap(), second.unwrap()];
        assert_eq!(outcomes.iter().filter(|&&o|o==DeviceConsumeOutcome::Consumed).count(),1);
        assert_eq!(outcomes.iter().filter(|&&o|o==DeviceConsumeOutcome::NotRedeemable).count(),1);
        assert_eq!(repo.consume_device_request_with_tokens(request.oid,records.clone(),Timestamp::now()).await.unwrap(),DeviceConsumeOutcome::NotRedeemable);
        // An opaque access token has no other source for its authentication.
        let token = repo.find_by_oid(records[0].oid).await.unwrap().unwrap();
        assert_eq!(token.data, records[0].data);
        let stored = repo.find_device_request_by_oid(request.oid).await.unwrap().unwrap();
        assert!(stored.completed_at.is_some());
        let ClientAuthorizationData::DeviceAuthorizationRequest(data) = stored.data else {panic!("wrong artifact kind")};
        assert_eq!(data.status,DeviceRequestStatus::Consumed);
        let count:i64 = row(&db,"SELECT count(*)::bigint n FROM client_authorization WHERE type IN ('access_token','refresh_token')").await.try_get("","n").unwrap();
        assert_eq!(count,2,"replay must not issue another token set");
    }).await;
}

async fn user(db: &DatabaseConnection, name: &str) -> (i64, Uuid) {
    let oid = Uuid::new_v4();
    let row = row(db, &format!(r#"INSERT INTO "user"(oid,name,name_normalized,email,email_normalized,email_verified,preferences)
        VALUES('{oid}','{name}','{name}','{name}@example.test','{name}@example.test',true,
        '{{"theme":"dark","compact_navigation":true}}') RETURNING id"#)).await;
    (row.try_get("", "id").unwrap(), oid)
}

async fn client(db: &DatabaseConnection, name: &str) -> (i64, Uuid) {
    let oid = Uuid::new_v4();
    let id = row(db, &format!("INSERT INTO client(oid,name,protocol) VALUES('{oid}','{name}','openid_connect') RETURNING id"))
        .await.try_get("", "id").unwrap();
    sql(
        db,
        &format!("INSERT INTO client_openid_connect(client_id) VALUES({id})"),
    )
    .await;
    (id, oid)
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_par_consumption_checks_lifecycle_owner_and_replay() {
    isolated(|db| async move {
        let (id, owner) = client(&db, "owner").await;
        let (_, other) = client(&db, "other").await;
        for (digest, kind, expiry, completed, revoked, expired) in [
            ("valid", "pushed_authorization_request", "1 day", "NULL", "NULL", false),
            ("expired", "pushed_authorization_request", "-1 day", "NULL", "NULL", false),
            ("completed", "pushed_authorization_request", "1 day", "now()", "NULL", false),
            ("revoked", "pushed_authorization_request", "1 day", "NULL", "now()", false),
            ("marked", "pushed_authorization_request", "1 day", "NULL", "NULL", true),
            ("wrong-type", "access_token", "1 day", "NULL", "NULL", false),
        ] {
            sql(&db, &format!("INSERT INTO client_authorization(client_id,type,data,expires_at,completed_at,revoked_at,expired)
                VALUES({id},'{kind}','{{\"request_uri_digest\":\"{digest}\",\"parameters\":{{\"response_type\":\"code\",\"client_id\":\"{owner}\",\"scope\":\"openid\",\"redirect_uri\":\"https://app.example/callback\",\"state\":\"test-state\"}}}}',
                now()+interval '{expiry}',{completed},{revoked},{expired})")).await;
        }
        let repo = PgGrantArtifactRepository::new(db.clone());
        assert!(repo.consume_pushed_authorization_request("valid", ClientOid::from_uuid(other), Timestamp::now()).await.unwrap().is_none());
        for digest in ["expired", "completed", "revoked", "marked", "wrong-type"] {
            assert!(repo.consume_pushed_authorization_request(digest, ClientOid::from_uuid(owner), Timestamp::now()).await.unwrap().is_none(), "{digest}");
        }
        let now = Timestamp::now();
        let (a, b) = tokio::join!(repo.consume_pushed_authorization_request("valid", ClientOid::from_uuid(owner), now), repo.consume_pushed_authorization_request("valid", ClientOid::from_uuid(owner), now));
        let consumed: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
        assert_eq!(consumed.len(), 1, "exactly one concurrent redemption succeeds");
        assert_eq!(consumed[0].parameters.scope, "openid");
        assert!(repo.consume_pushed_authorization_request("valid", ClientOid::from_uuid(owner), now).await.unwrap().is_none());
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_consent_isolated_by_user_client_and_resource() {
    isolated(|db| async move {
        let (a, alice) = user(&db, "alice").await;
        let (b, bob) = user(&db, "bob").await;
        let (c, app) = client(&db, "app").await;
        let (d, other_app) = client(&db, "other-app").await;
        let resource = Uuid::new_v4();
        sql(
            &db,
            &format!(
                "INSERT INTO resource(oid,uri,name) VALUES('{resource}','urn:test:api','API');
            INSERT INTO scope(id,code,name,description,resource_id,enabled) VALUES
            (1,'openid','OpenID','',NULL,true),(2,'email','Email','',NULL,true),
            (3,'read','Read','',(SELECT id FROM resource WHERE oid='{resource}'),true),(4,'disabled','Disabled','',NULL,false);
            INSERT INTO user_client_consent(user_id,client_id,scope_id) VALUES
            ({a},{c},1),({a},{c},3),({a},{c},4),({b},{c},2),({a},{d},2)"
            ),
        )
        .await;
        let repo = PgUserConsentRepository::new(db);
        let mut actual = repo
            .user_consented_scope_names(
                UserOid::from_uuid(alice),
                ClientOid::from_uuid(app),
                &["urn:test:api".into()],
            )
            .await
            .unwrap();
        actual.sort();
        assert_eq!(actual, ["openid", "read"]);
        assert_eq!(
            repo.user_consented_scope_names(
                UserOid::from_uuid(alice),
                ClientOid::from_uuid(app),
                &["urn:other".into()]
            )
            .await
            .unwrap(),
            ["openid"]
        );
        assert_eq!(
            repo.user_consented_scope_names(
                UserOid::from_uuid(bob),
                ClientOid::from_uuid(app),
                &[]
            )
            .await
            .unwrap(),
            ["email"]
        );
        assert_eq!(
            repo.user_consented_scope_names(
                UserOid::from_uuid(alice),
                ClientOid::from_uuid(other_app),
                &[]
            )
            .await
            .unwrap(),
            ["email"]
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_credential_lookup_excludes_unusable_and_orders_newest() {
    isolated(|db| async move {
        let (id, app) = client(&db, "app").await;
        let (other, other_app) = client(&db, "other").await;
        let mut expected = Vec::new();
        for (client, kind, age, expiry, revoked, secret) in [
            (id,"client_secret", "2 days", "1 day", "NULL", "older"),
            (id,"client_secret", "1 day", "1 day", "NULL", "newer"),
            (id,"client_secret", "0 days", "-1 day", "NULL", "expired"),
            (id,"client_secret", "0 days", "1 day", "now()", "revoked"),
            (id,"client_public_key", "0 days", "1 day", "NULL", "wrong-type"),
            (other,"client_secret", "0 days", "1 day", "NULL", "other-client"),
        ] {
            let oid = Uuid::new_v4();
            sql(&db, &format!("INSERT INTO client_openid_connect_credential(oid,client_openid_connect_id,type,data,hint,created_at,expires_at,revoked_at)
                VALUES('{oid}',(SELECT id FROM client_openid_connect WHERE client_id={client}),'{kind}','{{\"secret\":{{\"secret_ref\":\"{reference}\"}}}}','{secret}',now()-interval '{age}',now()+interval '{expiry}',{revoked})", reference = Uuid::new_v4())).await;
            if secret=="older" || secret=="newer" { expected.insert(0, oid); }
        }
        let repo = PgClientCredentialRepository::new(db);
        let found = repo
            .find_active_by_client_oid_and_type(
                ClientOid::from_uuid(app),
                ClientCredentialType::ClientSecret,
            )
            .await
            .unwrap();
        assert_eq!(
            found
                .iter()
                .map(|v| v.summary.oid.as_uuid())
                .collect::<Vec<_>>(),
            expected
        );
        let other = repo
            .find_active_by_client_oid_and_type(
                ClientOid::from_uuid(other_app),
                ClientCredentialType::ClientSecret,
            )
            .await
            .unwrap();
        assert_eq!(other.len(), 1);
        assert!(!expected.contains(&other[0].summary.oid.as_uuid()));
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_role_membership_filters_before_pagination() {
    isolated(|db| async move {
        let scope = Uuid::new_v4();
        sql(&db, &format!("INSERT INTO scope(id,oid,code,name,description) VALUES(1,'{scope}','read','Read','')")).await;
        for (id, name, matching) in [(1,"A unrelated",false),(2,"B match",true),(3,"C unrelated",false),(4,"D match",true)] {
            sql(&db, &format!("INSERT INTO role(id,oid,name,names) VALUES({id},'{}','{name}','{{\"en-US\":\"{name}\"}}')",Uuid::new_v4())).await;
            if matching { sql(&db, &format!("INSERT INTO role_permission(oid,role_id,scope_id) VALUES('{}',{id},1)",Uuid::new_v4())).await; }
        }
        let repo = PgRoleRepository::new(db);
        let query = |after| RoleQuery {
            filter: RoleFilter { scope_oid: Some(ScopeOid::from_uuid(scope)), ..Default::default() },
            order: RoleOrder::NameAsc,
            window: PageWindow { direction: PageDirection::Forward, after, before: None, limit: 1 },
        };
        let first = repo.list_roles(query(None)).await.unwrap();
        assert_eq!(first.items.iter().map(|r| r.item.name.as_str()).collect::<Vec<_>>(), ["B match"]);
        assert!(first.has_next_page);
        let next = repo.list_roles(query(Some(first.items[0].cursor.clone()))).await.unwrap();
        assert_eq!(next.items.iter().map(|r| r.item.name.as_str()).collect::<Vec<_>>(), ["D match"]);
        assert!(!next.has_next_page);
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_session_lifecycle_and_tied_cursor_round_trip() {
    isolated(|db| async move {
        let (id, owner) = user(&db, "owner").await;
        let (other_id, _) = user(&db, "other").await;
        let mut oids = Vec::new();
        for (user, status, expiry, revoked) in [(id,"active","1 day","NULL"),(id,"active","1 day","NULL"),(id,"active","1 day","NULL"),
            (id,"active","-1 day","NULL"),(id,"active","1 day","now()"),(id,"revoked","1 day","NULL"),(other_id,"active","1 day","NULL")] {
            let oid=Uuid::new_v4();oids.push(oid);
            sql(&db, &format!("INSERT INTO session(oid,user_id,status,amr,last_active_at,expires_at,revoked_at)
                VALUES('{oid}',{user},'{status}','[]','2026-01-01T00:00:00Z',now()+interval '{expiry}',{revoked})")).await;
        }
        let repo=PgSessionRepository::new(db.clone());
        let first=repo.list_active_page_by_user_oid(identity_domain::user::UserOid::from_uuid(owner),None,None,2,SessionPageDirection::Forward).await.unwrap();
        assert_eq!(first.items.iter().map(|v|Uuid::from(v.item.oid)).collect::<Vec<_>>(), [oids[2],oids[1]]);
        assert!(first.has_next_page);assert!(!first.has_previous_page);
        let next=repo.list_active_page_by_user_oid(identity_domain::user::UserOid::from_uuid(owner),Some(first.items[1].cursor),None,2,SessionPageDirection::Forward).await.unwrap();
        assert_eq!(next.items.iter().map(|v|Uuid::from(v.item.oid)).collect::<Vec<_>>(), [oids[0]]);
        assert!(!next.has_next_page);assert!(next.has_previous_page);
        let back=repo.list_active_page_by_user_oid(identity_domain::user::UserOid::from_uuid(owner),None,Some(next.items[0].cursor),2,SessionPageDirection::Backward).await.unwrap();
        assert_eq!(back.items.iter().map(|v|v.item.oid).collect::<Vec<_>>(),first.items.iter().map(|v|v.item.oid).collect::<Vec<_>>());
        assert!(!back.has_previous_page);assert!(back.has_next_page);
        for (oid, expected) in oids[..6].iter().zip([true,true,true,false,false,false]) {
            assert_eq!(repo.touch_active_by_oid(SessionOid::from_uuid(*oid)).await.unwrap(),expected);
            let timestamp:DbTimestamp=row(&db,&format!("SELECT last_active_at FROM session WHERE oid='{oid}'")).await.try_get("","last_active_at").unwrap();
            assert_eq!(timestamp.instant()>"2026-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),expected);
        }
        assert!(!repo.touch_active_by_oid(SessionOid::generate()).await.unwrap());
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_settings_upsert_preserves_distinct_keys_without_duplicates() {
    isolated(|db| async move {
        for (enabled, domain) in [
            (true, "https://first.example"),
            (false, "https://second.example"),
        ] {
            let changes = SettingChanges::default()
                .set_section_field(
                    &OpenIdConnectSettings {
                        dynamic_registration: DynamicRegistrationSettings { enabled },
                        ..Default::default()
                    },
                    "dynamic_registration.enabled",
                )
                .unwrap()
                .set_section_field(
                    &AppSettings {
                        login_domain: Some(domain.to_owned()),
                        ..AppSettings::default()
                    },
                    "login_domain",
                )
                .unwrap();
            write_settings(&db, changes).await.unwrap();
            assert_eq!(
                read_section::<AppSettings, _>(&db)
                    .await
                    .unwrap()
                    .login_domain,
                Some(domain.to_owned())
            );
            let actual = repository::setting::read_section::<OpenIdConnectSettings, _>(&db)
                .await
                .unwrap();
            assert_eq!(actual.dynamic_registration.enabled, enabled);
        }
        let count: i64 = row(&db, "SELECT count(*)::bigint n FROM setting")
            .await
            .try_get("", "n")
            .unwrap();
        assert_eq!(
            count, 2,
            "upsert must update existing keys instead of appending duplicates"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_account_updates_preserve_preferences_and_reverify_changed_email() {
    use identity_domain::user::{UserOid, UserRepository};

    isolated(|db| async move {
        let (_, oid)=user(&db,"owner").await;
        let repo = PgUserRepository::new(db.clone());
        let updated = repo
            .update_profile(
                UserOid::from_uuid(oid),
                UserProfilePatch {
                    preferred_mfa_method: Some(MfaMethod::Otp),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.preferred_mfa_method, MfaMethod::Otp);
        let prefs: serde_json::Value = row(
            &db,
            &format!("SELECT preferences FROM \"user\" WHERE oid='{oid}'"),
        )
        .await
        .try_get("", "preferences")
        .unwrap();
        assert_eq!(
            prefs,
            serde_json::json!({"theme":"dark","compact_navigation":true,"preferred_mfa_method":"otp"})
        );
        let unchanged = repo
            .update_identifier(
                UserOid::from_uuid(oid),
                UserIdentifierUpdate::Email {
                    value: "OWNER@example.test".into(),
                    normalized: "owner@example.test".into(),
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            unchanged.email_verified,
            "normalization-only changes keep verification"
        );
        let changed = repo
            .update_identifier(
                UserOid::from_uuid(oid),
                UserIdentifierUpdate::Email {
                    value: "new@example.test".into(),
                    normalized: "new@example.test".into(),
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(changed.name,"owner");assert_eq!(changed.email,"new@example.test");assert!(!changed.email_verified);
        assert_ne!(changed.version,unchanged.version);
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_collection_totals_match_filters_without_page_limits_or_join_duplicates() {
    use identity_domain::user::{UserFilter, UserRepository};
    use identity_infrastructure::database::repository::user::PgUserRepository;

    isolated(|db| async move {
        let (first_user, user_oid) = user(&db, "total_one").await;
        let (second_user, _) = user(&db, "totalXone").await;
        let (disabled_user, _) = user(&db, "total_two").await;
        sql(&db, &format!("UPDATE \"user\" SET enabled=false WHERE id={disabled_user}")).await;
        let users = PgUserRepository::new(db.clone());
        assert_eq!(users.count_users(UserFilter { query: Some("total_".into()), ..Default::default() }).await.unwrap(), 2);
        assert_eq!(users.count_users(UserFilter { query: Some("total_".into()), enabled: Some(true), ..Default::default() }).await.unwrap(), 1);
        assert_eq!(users.count_users(UserFilter { email: Some("missing@example.test".into()), ..Default::default() }).await.unwrap(), 0);

        let resource = Uuid::new_v4();
        let other_resource = Uuid::new_v4();
        let read = Uuid::new_v4();
        let role = Uuid::new_v4();
        sql(&db, &format!("INSERT INTO resource(oid,uri,name) VALUES('{resource}','urn:count:one','One'),('{other_resource}','urn:count:two','Two');
          INSERT INTO scope(id,oid,resource_id,code,name,description,enabled) VALUES
          (1,'{read}',(SELECT id FROM resource WHERE oid='{resource}'),'read','Read','',true),
          (2,'{}',(SELECT id FROM resource WHERE oid='{resource}'),'write','Write','',false),
          (3,'{}',(SELECT id FROM resource WHERE oid='{other_resource}'),'read','Read','',true),
          (4,'{}',NULL,'openid','OpenID','',true);
          INSERT INTO role(id,oid,name,names,enabled) VALUES
          (1,'{role}','Totals A','{{\"en-US\":\"Totals A\"}}',true),
          (2,'{}','Totals B','{{\"en-US\":\"Totals B\"}}',false),
          (3,'{}','Totals removed','{{\"en-US\":\"Totals removed\"}}',true);
          DELETE FROM role WHERE id=3;
          INSERT INTO role_permission(oid,role_id,scope_id) VALUES('{}',1,1),('{}',2,1);",
          Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4())).await;
        let roles = PgRoleRepository::new(db.clone());
        let resources = PgResourceRepository::new(db.clone());
        let role_filter = RoleFilter { scope_oid: Some(ScopeOid::from_uuid(read)), ..Default::default() };
        assert_eq!(roles.count_roles(role_filter.clone()).await.unwrap(), 2);
        let first = roles
            .list_roles(RoleQuery {
                filter: role_filter.clone(),
                order: RoleOrder::NameAsc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 1,
                },
            })
            .await
            .unwrap();
        assert_eq!(first.items.len(), 1);
        let next = roles
            .list_roles(RoleQuery {
                filter: role_filter.clone(),
                order: RoleOrder::NameAsc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: Some(first.items[0].cursor.clone()),
                    before: None,
                    limit: 1,
                },
            })
            .await
            .unwrap();
        assert_eq!(next.items.len(), 1);
        assert_eq!(roles.count_roles(role_filter).await.unwrap(), 2);
        assert_eq!(roles.count_roles(RoleFilter { enabled:Some(true),..Default::default() }).await.unwrap(), 1);
        assert_eq!(resources.count_scopes(ScopeFilter { resource_oid:Some(ResourceOid::from_uuid(resource)),..Default::default() }).await.unwrap(), 2);
        assert_eq!(resources.count_scopes(ScopeFilter { api_only:true,enabled:Some(true),role_oid:Some(RoleOid::from_uuid(role)),..Default::default() }).await.unwrap(), 1);

        sql(&db, r#"UPDATE scope SET name='Read metadata',description='read',
          names='{"en-US":"read"}',descriptions='{"en-US":"read"}' WHERE id=2"#).await;
        for (term, expected) in [("ReAd", vec!["read"]), ("read%", vec![]), ("read_", vec![])] {
            let filter = ScopeFilter {
                query: Some(term.into()),
                resource_oid: Some(ResourceOid::from_uuid(resource)),
                ..Default::default()
            };
            let scopes = resources.list_scopes(ScopeQuery {
                filter: filter.clone(), order: ScopeOrder::CodeAsc,
                window: PageWindow { direction: PageDirection::Forward, after: None, before: None, limit: 100 },
            }).await.unwrap();
            assert_eq!(scopes.items.iter().map(|item| item.item.code.as_str()).collect::<Vec<_>>(), expected);
            assert_eq!(resources.count_scopes(filter).await.unwrap(), expected.len() as u64);
        }

        let group = Uuid::new_v4();
        sql(&db, &format!("INSERT INTO user_group(id,oid,name,names,descriptions,enabled) VALUES
          (1,'{group}','Totals one','{{\"en-US\":\"Totals one\"}}','{{}}',true),
          (2,'{}','Totals two','{{\"en-US\":\"Totals two\"}}','{{}}',true);
          INSERT INTO group_membership(oid,group_id,user_id,enabled,revoked_at,reason) VALUES
          ('{}',1,{first_user},true,NULL,''),('{}',1,{second_user},true,NULL,''),('{}',2,{first_user},false,now(),'');
          INSERT INTO group_role(oid,group_id,role_id,enabled,reason) VALUES('{}',1,1,true,''),('{}',1,2,true,''),('{}',2,1,false,'');",
          Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4(),Uuid::new_v4())).await;
        let groups = PgGroupRepository::new(db.clone());
        assert_eq!(groups.count_groups(GroupFilter { query:Some("Totals".into()),..Default::default() }).await.unwrap(), 2);
        assert_eq!(groups.count_groups(GroupFilter { user_oid:Some(UserOid::from_uuid(user_oid)),role_oid:Some(RoleOid::from_uuid(role)),..Default::default() }).await.unwrap(), 1);

        let (app_id, app_oid) = client(&db, "count-app").await;
        let (other_app_id, other_app_oid) = client(&db, "count-other-app").await;
        sql(&db, &format!("INSERT INTO client_scope(client_id,scope_id) VALUES({app_id},1),({app_id},2),({other_app_id},1)")).await;
        assert_eq!(resources.count_client_scopes(ClientOid::from_uuid(app_oid)).await.unwrap(), 2);
        assert_eq!(resources.count_client_scopes(ClientOid::from_uuid(other_app_oid)).await.unwrap(), 1);
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_client_scope_grant_separates_client_and_user_ceilings() {
    use identity_domain::oauth_grant::AccessTokenPrincipal;
    use identity_infrastructure::database::seed;

    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        let (client_id, client_oid) = client(&db, "machine-app").await;
        let resource = Uuid::new_v4();
        sql(&db, &format!("INSERT INTO resource(oid,uri,name) VALUES('{resource}','urn:orders','Orders');
          INSERT INTO scope(oid,resource_id,code,name,description,enabled) VALUES('{}',(SELECT id FROM resource WHERE oid='{resource}'),'orders.read','Read orders','',true);
          INSERT INTO client_scope(client_id,scope_id) SELECT {client_id}, id FROM scope WHERE code IN ('orders.read','user.read') AND resource_id IS NOT NULL;",
          Uuid::new_v4())).await;

        let authority = PgAuthorityQueryRepository::new(db.clone());
        let codes = |principal| {
            let authority = &authority;
            async move { authority.client_scope_codes(ClientOid::from_uuid(client_oid), "urn:orders", principal).await.unwrap().unwrap() }
        };

        // Assigned rows bound user-delegated requests only.
        assert_eq!(codes(AccessTokenPrincipal::User).await, vec!["orders.read".to_owned()]);
        assert!(codes(AccessTokenPrincipal::Client).await.is_empty());
        let machine = authority.find_client_scope_authority(ClientOid::from_uuid(client_oid)).await.unwrap().unwrap();
        assert!(machine.permissions.is_empty());

        sql(&db, &format!("UPDATE client_scope SET client_granted=true WHERE client_id={client_id}")).await;

        assert_eq!(codes(AccessTokenPrincipal::Client).await, vec!["orders.read".to_owned()]);
        let machine = authority.find_client_scope_authority(ClientOid::from_uuid(client_oid)).await.unwrap().unwrap();
        assert_eq!(machine.permissions.into_iter().collect::<Vec<_>>(), vec![ManagementScope::from_name("user.read").unwrap()]);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_relation_node_batches_return_only_existing_records() {
    use identity_domain::user::{UserOid, UserRepository};
    use identity_infrastructure::database::repository::user::PgUserRepository;

    isolated(|db| async move {
        let (_, first_user) = user(&db, "batch_one").await;
        let (_, second_user) = user(&db, "batch_two").await;
        let (first_role, second_role) = (Uuid::new_v4(), Uuid::new_v4());
        sql(&db, &format!("INSERT INTO role(oid,name,names) VALUES('{first_role}','First','{{}}'),('{second_role}','Second','{{}}')")).await;
        let missing = Uuid::new_v4();

        let rbac = PgRoleRepository::new(db.clone());
        let mut roles = rbac
            .find_roles(vec![
                RoleOid::from_uuid(first_role),
                RoleOid::from_uuid(missing),
                RoleOid::from_uuid(second_role),
            ])
            .await
            .unwrap()
            .into_iter()
            .map(|role| (role.oid.as_uuid(), role.name))
            .collect::<Vec<_>>();
        roles.sort();
        let mut expected = vec![(first_role, "First".to_owned()), (second_role, "Second".to_owned())];
        expected.sort();
        assert_eq!(roles, expected);
        assert!(rbac.find_roles(Vec::new()).await.unwrap().is_empty());

        let users = PgUserRepository::new(db.clone());
        let mut found = users
            .find_users(vec![
                UserOid::from_uuid(second_user),
                UserOid::from_uuid(missing),
                UserOid::from_uuid(first_user),
            ])
            .await
            .unwrap()
            .into_iter()
            .map(|record| record.oid.as_uuid())
            .collect::<Vec<_>>();
        found.sort();
        let mut expected = vec![first_user, second_user];
        expected.sort();
        assert_eq!(found, expected);
        assert!(users.find_users(Vec::new()).await.unwrap().is_empty());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_settings_store_syncs_incrementally_by_updated_at_and_reconciles_deletes() {
    use identity_application::{
        openid_connect::settings::DeviceAuthorizationSettings, setting::AppSettings,
    };
    use identity_infrastructure::{
        database::seed::setting::ensure_setting_defaults,
        settings::{SettingRegistry, SettingsStore},
    };

    isolated(|db| async move {
        let registry = SettingRegistry::default()
            .register::<AppSettings>()
            .register::<OpenIdConnectSettings>();
        ensure_setting_defaults(&db, &registry).await.unwrap();

        let store = SettingsStore::new(db.clone(), registry).await.unwrap();
        let app = store.setting::<AppSettings>();
        let oidc = store.setting::<OpenIdConnectSettings>();
        assert_eq!(app.current().login_domain, None);

        // Update only `app.login_domain`; `app.domain` must keep `updated_at IS NULL`.
        let changes = SettingChanges::default()
            .set_section_field(
                &AppSettings {
                    login_domain: Some("https://login.first.example".to_owned()),
                    ..AppSettings::default()
                },
                "login_domain",
            )
            .unwrap();
        write_settings(&db, changes).await.unwrap();

        let login_updated_at: Option<DbTimestamp> =
            row(&db, "SELECT updated_at FROM setting WHERE key = 'app.login_domain'")
                .await
                .try_get("", "updated_at")
                .unwrap();
        let domain_updated_at: Option<DbTimestamp> =
            row(&db, "SELECT updated_at FROM setting WHERE key = 'app.domain'")
                .await
                .try_get("", "updated_at")
                .unwrap();
        assert!(login_updated_at.is_some());
        assert!(domain_updated_at.is_none());

        store.refresh().await.unwrap();
        assert_eq!(
            app.current().login_domain.as_deref(),
            Some("https://login.first.example")
        );

        // Writing the identical JSON value must not bump `updated_at`.
        let same_changes = SettingChanges::default()
            .set_section_field(
                &AppSettings {
                    login_domain: Some("https://login.first.example".to_owned()),
                    ..AppSettings::default()
                },
                "login_domain",
            )
            .unwrap();
        write_settings(&db, same_changes).await.unwrap();
        let login_updated_at_after_noop: Option<DbTimestamp> =
            row(&db, "SELECT updated_at FROM setting WHERE key = 'app.login_domain'")
                .await
                .try_get("", "updated_at")
                .unwrap();
        assert_eq!(login_updated_at, login_updated_at_after_noop);

        // A corrupt value written directly in SQL is rejected while keeping the last valid value.
        sql(
            &db,
            "UPDATE setting SET value = '0'::jsonb, updated_at = NOW() WHERE key = 'openid_connect.device_authorization.request_ttl_seconds'",
        )
        .await;
        store.refresh().await.unwrap();
        assert_eq!(
            oidc.current().device_authorization,
            DeviceAuthorizationSettings::default()
        );

        // Deleting a row is reconciled back to its default on full reconcile.
        sql(&db, "DELETE FROM setting WHERE key = 'app.login_domain'").await;
        store.refresh_full().await.unwrap();
        assert_eq!(app.current().login_domain, None);
    })
    .await;
}
