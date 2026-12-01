//! Single-use refresh rotation and once-per-grant replay auditing.
use chrono::{Duration, Utc};
use identity_domain::{
    audit::AuditAction,
    client_authorization::{
        AccessTokenData, AccessTokenPrincipal, ClientAuthorizationData,
        ClientAuthorizationRepository, PreparedAuthorizationRecord, RefreshRotation,
        RefreshTokenData, SpentRefreshToken,
    },
};
use identity_infrastructure::database::repository::client_authorization::ClientAuthorizationRepositoryImpl;
use sea_orm::DatabaseConnection;
use std::sync::Arc;
use tokio::task::JoinSet;
use uuid::Uuid;

use super::{common, scalar, semantic_count_for_target, sql};

struct Grant {
    user: Uuid,
    client: Uuid,
    code: Uuid,
    refresh: Uuid,
}

async fn grant(db: &DatabaseConnection) -> Grant {
    let [user, client, code, refresh] = [(); 4].map(|()| Uuid::new_v4());
    sql(db, &format!(r#"
        INSERT INTO "user" (oid,name,name_normalized,email,email_normalized) VALUES ('{user}','{user}','{user}','{user}@example.test','{user}@example.test');
        INSERT INTO client (oid,name,protocol) VALUES ('{client}','replay-test','openid_connect');
        INSERT INTO client_openid_connect (client_id) SELECT id FROM client WHERE oid='{client}';
        INSERT INTO client_authorization (oid,client_id,type,data,expires_at,revoked_at)
          SELECT '{code}',id,'authorization_code','{{"user_oid":"{user}"}}',now()+interval '1 day',now() FROM client WHERE oid='{client}';
        INSERT INTO client_authorization (oid,client_id,type,data,expires_at)
          SELECT '{refresh}',id,'refresh_token','{{"user_oid":"{user}","scope":"openid","authorization_code_oid":"{code}"}}',now()+interval '1 day'
          FROM client WHERE oid='{client}';
    "#)).await;
    Grant {
        user,
        client,
        code,
        refresh,
    }
}

fn successors(grant: &Grant, parent: Uuid) -> (Uuid, Vec<PreparedAuthorizationRecord>) {
    let refresh = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::hours(1);
    let records = vec![
        PreparedAuthorizationRecord {
            oid: Uuid::new_v4(),
            data: ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: "openid".to_owned(),
                resources: Vec::new(),
                user_oid: Some(grant.user.to_string()),
                principal: AccessTokenPrincipal::User,
                session_oid: None,
                protected_session_id: None,
                authorization_code_oid: Some(grant.code.to_string()),
                refresh_token_oid: Some(parent.to_string()),
                device_authorization_oid: None,
                client_authentication_mode: None,
                claims: None,
            }),
            expires_at,
        },
        PreparedAuthorizationRecord {
            oid: refresh,
            data: ClientAuthorizationData::RefreshToken(RefreshTokenData {
                scope: "openid".to_owned(),
                resources: Vec::new(),
                user_oid: grant.user.to_string(),
                session_oid: None,
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                acr_values: Vec::new(),
                rotated_from: Some(parent.to_string()),
                authorization_code_oid: Some(grant.code.to_string()),
                device_authorization_oid: None,
                client_authentication_mode: None,
            }),
            expires_at,
        },
    ];
    (refresh, records)
}

async fn replays(db: &DatabaseConnection, grant: &Grant) -> i64 {
    semantic_count_for_target(db, grant.user, Some(AuditAction::TokenReplay)).await
}

async fn active(db: &DatabaseConnection, grant: &Grant) -> i64 {
    scalar(db, &format!(
        "SELECT count(*)::bigint n FROM client_authorization WHERE revoked_at IS NULL AND client_id=(SELECT id FROM client WHERE oid='{}')",
        grant.client
    )).await
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn concurrent_refreshes_rotate_once_and_audit_one_replay() {
    common::isolated(|db| async move {
        let grant = grant(&db).await;
        let repo = Arc::new(ClientAuthorizationRepositoryImpl::new(db.clone()));
        let mut requests = JoinSet::new();
        for _ in 0..6 {
            let (_, issued) = successors(&grant, grant.refresh);
            let (repo, refresh, client) = (repo.clone(), grant.refresh, grant.client);
            requests.spawn(async move {
                repo.rotate_refresh_token(refresh, client, issued, Utc::now())
                    .await
                    .unwrap()
            });
        }
        let outcomes = requests.join_all().await;

        let count = |outcome| outcomes.iter().filter(|&&other| other == outcome).count();
        assert_eq!(count(RefreshRotation::Rotated), 1);
        assert_eq!(
            count(RefreshRotation::Rejected(SpentRefreshToken::Replayed)),
            1
        );
        assert_eq!(
            count(RefreshRotation::Rejected(SpentRefreshToken::Ended)),
            4
        );
        assert_eq!(active(&db, &grant).await, 0, "the replay ends the grant");
        assert_eq!(replays(&db, &grant).await, 1);

        let again = repo
            .reject_spent_refresh_token(grant.refresh, grant.client, Utc::now())
            .await
            .unwrap();
        assert_eq!(again, SpentRefreshToken::Ended);
        assert_eq!(replays(&db, &grant).await, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn failed_issuance_leaves_the_refresh_token_unspent() {
    common::isolated(|db| async move {
        let grant = grant(&db).await;
        let repo = ClientAuthorizationRepositoryImpl::new(db.clone());
        // The access token is stored before the refresh token's parent is
        // found missing, so both it and the spent mark must roll back.
        let (_, mut issued) = successors(&grant, grant.refresh);
        if let ClientAuthorizationData::RefreshToken(data) = &mut issued[1].data {
            data.rotated_from = Some(Uuid::new_v4().to_string());
        }
        assert!(
            repo.rotate_refresh_token(grant.refresh, grant.client, issued, Utc::now())
                .await
                .is_err()
        );
        assert_eq!(active(&db, &grant).await, 1);

        let (_, issued) = successors(&grant, grant.refresh);
        assert_eq!(
            repo.rotate_refresh_token(grant.refresh, grant.client, issued, Utc::now())
                .await
                .unwrap(),
            RefreshRotation::Rotated
        );
        assert_eq!(replays(&db, &grant).await, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn revoked_refresh_tokens_are_rejected_without_a_replay() {
    common::isolated(|db| async move {
        let repo = ClientAuthorizationRepositoryImpl::new(db.clone());

        // Revoked before it was ever rotated.
        let unused = grant(&db).await;
        sql(&db, &format!("UPDATE client_authorization SET revoked_at=now() WHERE oid='{}'", unused.refresh)).await;
        // Rotated, then withdrawn with the rest of the user's credentials.
        let withdrawn = grant(&db).await;
        let (_, issued) = successors(&withdrawn, withdrawn.refresh);
        repo.rotate_refresh_token(withdrawn.refresh, withdrawn.client, issued, Utc::now()).await.unwrap();
        sql(&db, &format!(
            r#"UPDATE client_authorization SET revoked_at=coalesce(revoked_at,now()),data=data||'{{"_authority_withdrawn":true}}' WHERE data->>'user_oid'='{}'"#,
            withdrawn.user
        )).await;
        // Rotated, then revoked by its client.
        let signed_out = grant(&db).await;
        let (current, issued) = successors(&signed_out, signed_out.refresh);
        repo.rotate_refresh_token(signed_out.refresh, signed_out.client, issued, Utc::now()).await.unwrap();
        repo.revoke_refresh_grant_for_client(current, signed_out.client, Utc::now()).await.unwrap();

        for grant in [unused, withdrawn, signed_out] {
            assert_eq!(
                repo.reject_spent_refresh_token(grant.refresh, grant.client, Utc::now()).await.unwrap(),
                SpentRefreshToken::Ended
            );
            assert_eq!(replays(&db, &grant).await, 0);
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn authorization_code_replay_is_audited_once() {
    common::isolated(|db| async move {
        let repo = Arc::new(ClientAuthorizationRepositoryImpl::new(db.clone()));
        let replayed = grant(&db).await;
        let mut requests = JoinSet::new();
        for _ in 0..4 {
            let (repo, code) = (repo.clone(), replayed.code);
            requests.spawn(async move {
                repo.revoke_access_tokens_for_authorization_code(code)
                    .await
                    .unwrap();
            });
        }
        requests.join_all().await;
        assert_eq!(active(&db, &replayed).await, 0);
        assert_eq!(replays(&db, &replayed).await, 1);

        let withdrawn = grant(&db).await;
        sql(&db, &format!(
            r#"UPDATE client_authorization SET revoked_at=coalesce(revoked_at,now()),data=data||'{{"_authority_withdrawn":true}}' WHERE data->>'user_oid'='{}'"#,
            withdrawn.user
        )).await;
        repo.revoke_access_tokens_for_authorization_code(withdrawn.code).await.unwrap();
        assert_eq!(replays(&db, &withdrawn).await, 0);
    })
    .await;
}
