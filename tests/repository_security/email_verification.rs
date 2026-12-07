//! Email verification against PostgreSQL: send admission, single-use links,
//! links voided by later address changes, concurrent confirmation, and the
//! audit written in the same transaction as the verified address.

use std::sync::Arc;

use identity_domain::{
    audit::AuditAction,
    authentication::{
        ChallengeRepository, EMAIL_VERIFICATION_DELIVERY, EmailVerificationAdmission,
        EmailVerificationOutcome, EmailVerificationRequest, MAX_EMAIL_VERIFICATION_SENDS,
    },
    email::{EmailMessage, OutboundEmail},
    user::{
        UserOid,
        repository::{UserIdentifierUpdate, UserRepository},
    },
};
use identity_infrastructure::database::repository::{
    authentication::PgChallengeRepository, user::PgUserRepository,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use crate::common;

async fn insert_user(db: &DatabaseConnection, email: &str, verified: bool) -> UserOid {
    let oid = Uuid::new_v4();
    let name = format!("verify-{}", &oid.simple().to_string()[..12]);
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO \"user\"(oid,name,name_normalized,email,email_normalized,email_verified) VALUES($1,$2,$2,$3,$4,$5)",
        [
            oid.into(),
            name.into(),
            email.into(),
            email.to_lowercase().into(),
            verified.into(),
        ],
    ))
    .await
    .unwrap();
    UserOid::from_uuid(oid)
}

fn request(user: UserOid, email: &str, token: &str) -> EmailVerificationRequest {
    let now = Timestamp::now();
    EmailVerificationRequest {
        user_oid: user,
        email: email.to_owned(),
        email_normalized: email.to_lowercase(),
        token_digest: format!("digest-{token}"),
        message: OutboundEmail {
            kind: "email_verification",
            message: EmailMessage {
                to_address: email.to_owned(),
                to_name: None,
                subject: "Verify".to_owned(),
                html: format!("link-{token}"),
            },
            expires_at: now + SignedDuration::from_hours(24),
        },
        now,
        expires_at: now + SignedDuration::from_hours(24),
        delivery: EMAIL_VERIFICATION_DELIVERY,
    }
}

async fn stored_email(db: &DatabaseConnection, user: UserOid) -> (String, bool, Uuid) {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT email,email_verified,version FROM \"user\" WHERE oid=$1",
            [Uuid::from(user).into()],
        ))
        .await
        .unwrap()
        .unwrap();
    (
        row.try_get("", "email").unwrap(),
        row.try_get("", "email_verified").unwrap(),
        row.try_get("", "version").unwrap(),
    )
}

/// Pretend the last email went out long enough ago to send another.
async fn age_last_send(db: &DatabaseConnection, user: UserOid) {
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE authentication_challenge SET sent_at = sent_at - interval '2 minutes' \
         WHERE purpose = 'email_verification' AND user_id = (SELECT id FROM \"user\" WHERE oid=$1)",
        [Uuid::from(user).into()],
    ))
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn sends_are_spaced_limited_and_refused_for_taken_or_verified_addresses() {
    common::isolated(|db| async move {
        let repository =
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await);
        let user = insert_user(&db, "ada@example.test", true).await;
        insert_user(&db, "taken@example.test", false).await;

        assert_eq!(
            repository
                .admit_email_verification(request(user, "ada@example.test", "current"))
                .await
                .unwrap(),
            EmailVerificationAdmission::AlreadyVerified
        );
        assert_eq!(
            repository
                .admit_email_verification(request(user, "Taken@example.test", "taken"))
                .await
                .unwrap(),
            EmailVerificationAdmission::EmailExists
        );
        // A refused request queues nothing.
        assert_eq!(common::queued_emails(&db).await, 0);

        let first = repository
            .admit_email_verification(request(user, "Ada.New@example.test", "first"))
            .await
            .unwrap();
        let EmailVerificationAdmission::Admitted { verification, .. } = first else {
            panic!("first send should be admitted: {first:?}");
        };
        assert!(verification.changes_email);
        assert!(matches!(
            repository
                .admit_email_verification(request(user, "ada.new@example.test", "too-soon"))
                .await
                .unwrap(),
            EmailVerificationAdmission::TooSoon { .. }
        ));

        for send in 2..=MAX_EMAIL_VERIFICATION_SENDS {
            age_last_send(&db, user).await;
            assert!(
                matches!(
                    repository
                        .admit_email_verification(request(
                            user,
                            "ada.new@example.test",
                            &format!("send-{send}")
                        ))
                        .await
                        .unwrap(),
                    EmailVerificationAdmission::Admitted { .. }
                ),
                "send {send} should be admitted"
            );
        }
        age_last_send(&db, user).await;
        assert_eq!(
            repository
                .admit_email_verification(request(user, "ada.new@example.test", "over-limit"))
                .await
                .unwrap(),
            EmailVerificationAdmission::LimitReached
        );
        // The refused requests left the address untouched, and only the
        // admitted ones queued their email.
        assert_eq!(stored_email(&db, user).await.0, "ada@example.test");
        assert_eq!(
            common::queued_emails(&db).await,
            i64::from(MAX_EMAIL_VERIFICATION_SENDS)
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_link_replaces_the_address_once_and_is_audited_with_it() {
    common::isolated(|db| async move {
        let repository =
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await);
        let user = insert_user(&db, "ada@example.test", true).await;
        let (_, _, version_before) = stored_email(&db, user).await;
        repository
            .admit_email_verification(request(user, "Ada.New@example.test", "change"))
            .await
            .unwrap();
        assert!(
            repository
                .pending_email_verification(user, Timestamp::now())
                .await
                .unwrap()
                .is_some()
        );

        // An expired link is refused like an unknown one.
        assert_eq!(
            repository
                .confirm_email_verification(
                    "digest-change",
                    Timestamp::now() + SignedDuration::from_hours(24 * 2)
                )
                .await
                .unwrap(),
            EmailVerificationOutcome::Invalid
        );

        let outcome = repository
            .confirm_email_verification("digest-change", Timestamp::now())
            .await
            .unwrap();
        assert_eq!(
            outcome,
            EmailVerificationOutcome::Verified {
                user_oid: user,
                email: "Ada.New@example.test".to_owned(),
                changed: true,
            }
        );
        let (email, verified, version_after) = stored_email(&db, user).await;
        assert_eq!(email, "Ada.New@example.test");
        assert!(verified);
        assert_ne!(version_before, version_after);
        assert!(
            repository
                .pending_email_verification(user, Timestamp::now())
                .await
                .unwrap()
                .is_none()
        );

        let audit = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT actor_kind,actor_oid,changes FROM audit WHERE target_oid=$1 AND action=$2",
                [
                    Uuid::from(user).into(),
                    AuditAction::AccountEmailVerify.to_string().into(),
                ],
            ))
            .await
            .unwrap()
            .expect("the verified address is audited");
        assert_eq!(
            audit.try_get::<Uuid>("", "actor_oid").unwrap(),
            Uuid::from(user)
        );
        let changes: serde_json::Value = audit.try_get("", "changes").unwrap();
        assert!(changes.to_string().contains("\"email\""), "{changes}");

        // The link is single-use.
        assert_eq!(
            repository
                .confirm_email_verification("digest-change", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::Invalid
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn later_changes_void_older_links() {
    common::isolated(|db| async move {
        let repository =
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await);
        let users = PgUserRepository::new(db.clone());
        let user = insert_user(&db, "ada@example.test", false).await;

        // A newer request replaces the older link.
        repository
            .admit_email_verification(request(user, "ada@example.test", "older"))
            .await
            .unwrap();
        age_last_send(&db, user).await;
        repository
            .admit_email_verification(request(user, "ada.new@example.test", "newer"))
            .await
            .unwrap();
        assert_eq!(
            repository
                .confirm_email_verification("digest-older", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::Invalid
        );

        // Changing the address directly discards the pending verification.
        users
            .update_identifier(
                user,
                UserIdentifierUpdate::Email {
                    value: "ada.other@example.test".to_owned(),
                    normalized: "ada.other@example.test".to_owned(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            repository
                .confirm_email_verification("digest-newer", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::Invalid
        );
        let (email, verified, _) = stored_email(&db, user).await;
        assert_eq!(email, "ada.other@example.test");
        assert!(!verified);

        // Another account taking the address before the link is followed.
        age_last_send(&db, user).await;
        repository
            .admit_email_verification(request(user, "contested@example.test", "contested"))
            .await
            .unwrap();
        insert_user(&db, "contested@example.test", false).await;
        assert_eq!(
            repository
                .confirm_email_verification("digest-contested", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::EmailExists
        );
        assert_eq!(stored_email(&db, user).await.0, "ada.other@example.test");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn concurrent_confirmations_use_a_link_once() {
    common::isolated(|db| async move {
        let repository = Arc::new(
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await),
        );
        let user = insert_user(&db, "ada@example.test", false).await;
        repository
            .admit_email_verification(request(user, "ada@example.test", "race"))
            .await
            .unwrap();

        let attempts = (0..8).map(|_| {
            let repository = Arc::clone(&repository);
            tokio::spawn(async move {
                repository
                    .confirm_email_verification("digest-race", Timestamp::now())
                    .await
            })
        });
        let mut verified = 0;
        for attempt in attempts {
            match attempt.await.unwrap().unwrap() {
                EmailVerificationOutcome::Verified { changed, .. } => {
                    assert!(!changed);
                    verified += 1;
                }
                EmailVerificationOutcome::Invalid => {}
                other => panic!("unexpected outcome {other:?}"),
            }
        }
        assert_eq!(verified, 1);
        let audits = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT count(*) AS n FROM audit WHERE target_oid=$1 AND action=$2",
                [
                    Uuid::from(user).into(),
                    AuditAction::AccountEmailVerify.to_string().into(),
                ],
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get::<i64>("", "n")
            .unwrap();
        assert_eq!(audits, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_failed_audit_keeps_the_address_and_the_link() {
    common::isolated(|db| async move {
        let repository =
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await);
        let user = insert_user(&db, "ada@example.test", true).await;
        repository
            .admit_email_verification(request(user, "ada.new@example.test", "rollback"))
            .await
            .unwrap();

        db.execute_unprepared(&format!(
            "ALTER TABLE audit ADD CONSTRAINT identity_test_fail_audit \
             CHECK (action IS DISTINCT FROM '{}') NOT VALID",
            AuditAction::AccountEmailVerify
        ))
        .await
        .unwrap();
        let result = repository
            .confirm_email_verification("digest-rollback", Timestamp::now())
            .await;
        db.execute_unprepared("ALTER TABLE audit DROP CONSTRAINT identity_test_fail_audit")
            .await
            .unwrap();

        assert!(result.is_err());
        let (email, verified, _) = stored_email(&db, user).await;
        assert_eq!(email, "ada@example.test");
        assert!(verified);
        // The link was not consumed and still works.
        assert!(matches!(
            repository
                .confirm_email_verification("digest-rollback", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::Verified { changed: true, .. }
        ));
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn canceling_verification_voids_link_without_resetting_rate_limit() {
    common::isolated(|db| async move {
        let repository =
            PgChallengeRepository::new(db.clone()).with_email_queue(common::email_queue(&db).await);
        let user = insert_user(&db, "ada@example.test", false).await;

        assert!(matches!(
            repository
                .admit_email_verification(request(user, "ada@example.test", "first"))
                .await
                .unwrap(),
            EmailVerificationAdmission::Admitted { .. }
        ));
        assert!(repository.cancel_email_verification(user).await.unwrap());
        assert!(!repository.cancel_email_verification(user).await.unwrap());
        assert_eq!(
            repository
                .confirm_email_verification("digest-first", Timestamp::now())
                .await
                .unwrap(),
            EmailVerificationOutcome::Invalid
        );
        assert!(
            repository
                .pending_email_verification(user, Timestamp::now())
                .await
                .unwrap()
                .is_none()
        );

        assert!(matches!(
            repository
                .admit_email_verification(request(user, "ada@example.test", "too-soon"))
                .await
                .unwrap(),
            EmailVerificationAdmission::TooSoon { .. }
        ));

        for send in 2..=MAX_EMAIL_VERIFICATION_SENDS {
            age_last_send(&db, user).await;
            assert!(matches!(
                repository
                    .admit_email_verification(request(
                        user,
                        "ada@example.test",
                        &format!("send-{send}")
                    ))
                    .await
                    .unwrap(),
                EmailVerificationAdmission::Admitted { .. }
            ));
            assert!(repository.cancel_email_verification(user).await.unwrap());
        }

        age_last_send(&db, user).await;
        assert_eq!(
            repository
                .admit_email_verification(request(user, "ada@example.test", "over-limit"))
                .await
                .unwrap(),
            EmailVerificationAdmission::LimitReached
        );
    })
    .await;
}
