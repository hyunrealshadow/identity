//! Single-use refresh rotation and once-per-grant replay auditing.
use identity_domain::{
    audit::AuditAction,
    authentication::{SessionOid, repository::SessionRepository},
    oauth_grant::{
        AccessTokenData, AccessTokenPrincipal, ClientAuthorizationData, ClientAuthorizationOid,
        DevicePollOutcome, GrantArtifactRepository, PreparedAuthorizationRecord, RefreshRotation,
        RefreshTokenData, SpentRefreshToken,
    },
    user::UserOid,
};
use identity_infrastructure::database::repository::{
    authentication::PgSessionRepository, oauth_grant::PgGrantArtifactRepository,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait};
use std::{sync::Arc, time::Duration as StdDuration};
use tokio::{task::JoinSet, time};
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

fn successors(
    grant: &Grant,
    parent: ClientAuthorizationOid,
) -> (ClientAuthorizationOid, Vec<PreparedAuthorizationRecord>) {
    let refresh = ClientAuthorizationOid::generate();
    let expires_at = Timestamp::now() + SignedDuration::from_hours(1);
    let user_oid = UserOid::from_uuid(grant.user);
    let code_oid = ClientAuthorizationOid::from_uuid(grant.code);
    let records = vec![
        PreparedAuthorizationRecord {
            oid: ClientAuthorizationOid::generate(),
            data: ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: "openid".to_owned(),
                resources: Vec::new(),
                user_oid: Some(user_oid),
                principal: AccessTokenPrincipal::User,
                session_oid: None,
                protected_session_id: None,
                authorization_code_oid: Some(code_oid),
                refresh_token_oid: Some(parent),
                device_authorization_oid: None,
                client_authentication_mode: None,
                claims: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
            }),
            expires_at,
        },
        PreparedAuthorizationRecord {
            oid: refresh,
            data: ClientAuthorizationData::RefreshToken(RefreshTokenData {
                scope: "openid".to_owned(),
                resources: Vec::new(),
                user_oid,
                session_oid: None,
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                acr_values: Vec::new(),
                rotated_from: Some(parent),
                authorization_code_oid: Some(code_oid),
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
        let repo = Arc::new(PgGrantArtifactRepository::new(db.clone()));
        let mut requests = JoinSet::new();
        for _ in 0..6 {
            let refresh = ClientAuthorizationOid::from_uuid(grant.refresh);
            let (_, issued) = successors(&grant, refresh);
            let (repo, client) = (repo.clone(), grant.client);
            requests.spawn(async move {
                repo.rotate_refresh_token(
                    refresh,
                    identity_domain::client::ClientOid::from_uuid(client),
                    issued,
                    Timestamp::now(),
                )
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
            .reject_spent_refresh_token(
                ClientAuthorizationOid::from_uuid(grant.refresh),
                identity_domain::client::ClientOid::from_uuid(grant.client),
                Timestamp::now(),
            )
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
        let repo = PgGrantArtifactRepository::new(db.clone());
        // The access token is stored before the refresh token's parent is
        // found missing, so both it and the spent mark must roll back.
        let refresh_oid = ClientAuthorizationOid::from_uuid(grant.refresh);
        let (_, mut issued) = successors(&grant, refresh_oid);
        if let ClientAuthorizationData::RefreshToken(data) = &mut issued[1].data {
            data.rotated_from = Some(ClientAuthorizationOid::generate());
        }
        assert!(
            repo.rotate_refresh_token(
                refresh_oid,
                identity_domain::client::ClientOid::from_uuid(grant.client),
                issued,
                Timestamp::now()
            )
            .await
            .is_err()
        );
        assert_eq!(active(&db, &grant).await, 1);

        let (_, issued) = successors(&grant, refresh_oid);
        assert_eq!(
            repo.rotate_refresh_token(
                refresh_oid,
                identity_domain::client::ClientOid::from_uuid(grant.client),
                issued,
                Timestamp::now()
            )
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
        let repo = PgGrantArtifactRepository::new(db.clone());

        // Revoked before it was ever rotated.
        let unused = grant(&db).await;
        sql(&db, &format!("UPDATE client_authorization SET revoked_at=now() WHERE oid='{}'", unused.refresh)).await;
        // Rotated, then withdrawn with the rest of the user's credentials.
        let withdrawn = grant(&db).await;
        let withdrawn_refresh = ClientAuthorizationOid::from_uuid(withdrawn.refresh);
        let (_, issued) = successors(&withdrawn, withdrawn_refresh);
        repo.rotate_refresh_token(withdrawn_refresh, identity_domain::client::ClientOid::from_uuid(withdrawn.client), issued, Timestamp::now()).await.unwrap();
        sql(&db, &format!(
            r#"UPDATE client_authorization SET revoked_at=coalesce(revoked_at,now()),data=data||'{{"_authority_withdrawn":true}}' WHERE data->>'user_oid'='{}'"#,
            withdrawn.user
        )).await;
        // Rotated, then revoked by its client.
        let signed_out = grant(&db).await;
        let signed_out_refresh = ClientAuthorizationOid::from_uuid(signed_out.refresh);
        let (current, issued) = successors(&signed_out, signed_out_refresh);
        repo.rotate_refresh_token(signed_out_refresh, identity_domain::client::ClientOid::from_uuid(signed_out.client), issued, Timestamp::now()).await.unwrap();
        repo.revoke_refresh_grant_for_client(current, identity_domain::client::ClientOid::from_uuid(signed_out.client), Timestamp::now()).await.unwrap();

        for grant in [unused, withdrawn, signed_out] {
            assert_eq!(
                repo.reject_spent_refresh_token(ClientAuthorizationOid::from_uuid(grant.refresh), identity_domain::client::ClientOid::from_uuid(grant.client), Timestamp::now()).await.unwrap(),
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
        let repo = Arc::new(PgGrantArtifactRepository::new(db.clone()));
        let replayed = grant(&db).await;
        let mut requests = JoinSet::new();
        for _ in 0..4 {
            let (repo, code) = (repo.clone(), ClientAuthorizationOid::from_uuid(replayed.code));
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
        repo.revoke_access_tokens_for_authorization_code(ClientAuthorizationOid::from_uuid(withdrawn.code)).await.unwrap();
        assert_eq!(replays(&db, &withdrawn).await, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_code_replay_leaves_no_token_of_a_concurrent_rotation() {
    common::isolated(|db| async move {
        let grant = grant(&db).await;
        let repo = PgGrantArtifactRepository::new(db.clone());
        // A rotation paused before its commit: it holds the family lock and its
        // successor is not visible to others yet.
        let rotation = db.begin().await.unwrap();
        rotation
            .execute_unprepared(&format!(
                r#"SELECT pg_advisory_xact_lock(hashtextextended('{0}',0));
                   UPDATE client_authorization SET revoked_at=now() WHERE oid='{0}';
                   INSERT INTO client_authorization (oid,client_id,type,data,expires_at)
                     SELECT gen_random_uuid(),id,'refresh_token',
                       '{{"user_oid":"{1}","rotated_from":"{0}","authorization_code_oid":"{2}"}}',now()+interval '1 day'
                     FROM client WHERE oid='{3}';"#,
                grant.refresh, grant.user, grant.code, grant.client
            ))
            .await
            .unwrap();
        let code = ClientAuthorizationOid::from_uuid(grant.code);
        let replay = tokio::spawn(async move {
            repo.revoke_access_tokens_for_authorization_code(code).await
        });
        time::sleep(StdDuration::from_millis(300)).await;
        assert!(!replay.is_finished(), "the replay must wait for the rotation");
        rotation.commit().await.unwrap();
        replay.await.unwrap().unwrap();
        assert_eq!(active(&db, &grant).await, 0);
        assert_eq!(replays(&db, &grant).await, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn rotation_waits_for_a_client_writer_without_holding_its_tokens() {
    common::isolated(|db| async move {
        let grant = grant(&db).await;
        let repo = PgGrantArtifactRepository::new(db.clone());
        // A registration update locks its client, then the client's tokens.
        let writer = db.begin().await.unwrap();
        writer
            .execute_unprepared(&format!(
                "SELECT 1 FROM client WHERE oid='{}' FOR UPDATE",
                grant.client
            ))
            .await
            .unwrap();
        let refresh = ClientAuthorizationOid::from_uuid(grant.refresh);
        let (_, issued) = successors(&grant, refresh);
        let client = grant.client;
        let rotation = tokio::spawn(async move {
            repo.rotate_refresh_token(
                refresh,
                identity_domain::client::ClientOid::from_uuid(client),
                issued,
                Timestamp::now(),
            )
            .await
        });
        time::sleep(StdDuration::from_millis(300)).await;
        assert!(!rotation.is_finished(), "rotation must wait for the writer");
        writer
            .execute_unprepared(&format!(
                r#"UPDATE client_authorization SET revoked_at=coalesce(revoked_at,now()),data=data||'{{"_authority_withdrawn":true}}'
                   WHERE client_id=(SELECT id FROM client WHERE oid='{}')"#,
                grant.client
            ))
            .await
            .unwrap();
        writer.commit().await.unwrap();
        assert_eq!(
            rotation.await.unwrap().unwrap(),
            RefreshRotation::Rejected(SpentRefreshToken::Ended)
        );
        assert_eq!(active(&db, &grant).await, 0);
        assert_eq!(replays(&db, &grant).await, 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn sign_out_and_device_revocation_end_a_grant_without_a_replay() {
    common::isolated(|db| async move {
        let repo = PgGrantArtifactRepository::new(db.clone());

        // Signed out with a rotated refresh token and an unredeemed code.
        let signed_out = grant(&db).await;
        let session = Uuid::new_v4();
        sql(&db, &format!(r#"
            INSERT INTO session (oid,user_id,status,amr,last_active_at,authenticated_at,expires_at)
              SELECT '{session}',id,'active','["pwd"]',now(),now(),now()+interval '7 days' FROM "user" WHERE oid='{}';
            UPDATE client_authorization SET revoked_at=NULL WHERE oid='{}';
        "#, signed_out.user, signed_out.code)).await;
        let signed_out_refresh = ClientAuthorizationOid::from_uuid(signed_out.refresh);
        let (_, issued) = successors(&signed_out, signed_out_refresh);
        repo.rotate_refresh_token(signed_out_refresh, identity_domain::client::ClientOid::from_uuid(signed_out.client), issued, Timestamp::now()).await.unwrap();
        sql(&db, &format!(
            r#"UPDATE client_authorization SET data=data||'{{"session_oid":"{session}"}}' WHERE data->>'user_oid'='{}'"#,
            signed_out.user
        )).await;
        PgSessionRepository::new(db.clone())
            .revoke_by_oid(SessionOid::from_uuid(session), Timestamp::now(), None)
            .await
            .unwrap();
        assert_eq!(active(&db, &signed_out).await, 0);
        repo.revoke_access_tokens_for_authorization_code(ClientAuthorizationOid::from_uuid(signed_out.code)).await.unwrap();

        // The device behind a rotated refresh token was revoked.
        let device = grant(&db).await;
        let relation = Uuid::new_v4();
        let device_refresh = ClientAuthorizationOid::from_uuid(device.refresh);
        let (_, issued) = successors(&device, device_refresh);
        repo.rotate_refresh_token(device_refresh, identity_domain::client::ClientOid::from_uuid(device.client), issued, Timestamp::now()).await.unwrap();
        sql(&db, &format!(r#"
            INSERT INTO client_authorization (oid,client_id,type,data,expires_at)
              SELECT '{relation}',id,'device_authorization','{{}}',now()+interval '1 day' FROM client WHERE oid='{}';
            UPDATE client_authorization SET data=data||'{{"device_authorization_oid":"{relation}"}}' WHERE data->>'user_oid'='{}';
        "#, device.client, device.user)).await;
        assert!(
            PgGrantArtifactRepository::new(db.clone())
                .revoke_device_authorization(ClientAuthorizationOid::from_uuid(relation), Timestamp::now())
                .await
                .unwrap()
        );
        assert_eq!(active(&db, &device).await, 0);

        for grant in [signed_out, device] {
            assert_eq!(
                repo.reject_spent_refresh_token(ClientAuthorizationOid::from_uuid(grant.refresh), identity_domain::client::ClientOid::from_uuid(grant.client), Timestamp::now()).await.unwrap(),
                SpentRefreshToken::Ended
            );
            assert_eq!(replays(&db, &grant).await, 0);
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_terminated_grant_is_not_audited_again_for_its_code() {
    common::isolated(|db| async move {
        let repo = PgGrantArtifactRepository::new(db.clone());
        let grant = grant(&db).await;
        let refresh = ClientAuthorizationOid::from_uuid(grant.refresh);
        let (_, issued) = successors(&grant, refresh);
        repo.rotate_refresh_token(
            refresh,
            identity_domain::client::ClientOid::from_uuid(grant.client),
            issued,
            Timestamp::now(),
        )
        .await
        .unwrap();
        // A replay is still detected while the subject may not be issued tokens.
        sql(
            &db,
            &format!(
                r#"UPDATE "user" SET enabled=false WHERE oid='{}'"#,
                grant.user
            ),
        )
        .await;
        let (_, issued) = successors(&grant, refresh);
        assert_eq!(
            repo.rotate_refresh_token(
                refresh,
                identity_domain::client::ClientOid::from_uuid(grant.client),
                issued,
                Timestamp::now()
            )
            .await
            .unwrap(),
            RefreshRotation::Rejected(SpentRefreshToken::Replayed)
        );
        repo.revoke_access_tokens_for_authorization_code(ClientAuthorizationOid::from_uuid(
            grant.code,
        ))
        .await
        .unwrap();
        assert_eq!(replays(&db, &grant).await, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_disabled_client_refuses_its_device_request_without_failing() {
    common::isolated(|db| async move {
        let grant = grant(&db).await;
        let request = Uuid::new_v4();
        sql(&db, &format!(r#"
            INSERT INTO client_authorization (oid,client_id,type,data,expires_at)
              SELECT '{request}',id,'device_authorization_request','{{}}',now()+interval '1 day' FROM client WHERE oid='{0}';
            UPDATE client SET enabled=false WHERE oid='{0}';
        "#, grant.client)).await;
        let devices = PgGrantArtifactRepository::new(db.clone());
        let request_oid = ClientAuthorizationOid::from_uuid(request);
        assert!(!devices.deny_device_request(request_oid, UserOid::from_uuid(grant.user), Timestamp::now()).await.unwrap());
        assert_eq!(
            devices.record_device_poll(request_oid, Timestamp::now()).await.unwrap(),
            DevicePollOutcome::NotPollable
        );
    })
    .await;
}
