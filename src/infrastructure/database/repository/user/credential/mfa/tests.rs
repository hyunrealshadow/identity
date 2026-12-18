use std::collections::BTreeMap;

use identity_domain::{
    authorization::{self as rbac, ManagementScope},
    user::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, CredentialType, PasskeyOid,
        Password, RecoveryCodeCredentialData, UserCredentialOid, UserOid,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    },
};
use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, TransactionTrait, Value};
use uuid::Uuid;

use super::{consume_recovery_code, install_recovery_codes};
use crate::database::{
    repository::user::{PgUserCredentialRepository, codec::encode_recovery_code},
    timestamp::ToDb,
};

fn recovery_code(hash: &str) -> RecoveryCodeCredentialData {
    RecoveryCodeCredentialData {
        secret: Password::Argon2(Argon2Password {
            hash: hash.to_owned(),
            salt: "test-salt".to_owned(),
            options: Argon2Options {
                variant: Argon2Variant::Argon2id,
                version: Argon2Version::Argon2013,
                time_cost: 2,
                memory_cost: 19_456,
                parallelism: 1,
            },
        }),
    }
}

fn recovery_code_row(hash: &str) -> Value {
    Value::from(encode_recovery_code(&recovery_code(hash)).unwrap())
}

fn id_row(id: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([("id".to_owned(), id.into())])
}

fn deleted_otp_row() -> BTreeMap<String, Value> {
    let mut row = deleted_passkey_row();
    row.insert("type".to_owned(), Value::from("otp"));
    row.insert(
        "data".to_owned(),
        Value::from(serde_json::json!({ "secret": { "secret_ref": Uuid::new_v4() }, "digits": 6 })),
    );
    row
}

fn deleted_passkey_row() -> BTreeMap<String, Value> {
    let now = jiff::Timestamp::now().to_db();
    BTreeMap::from([
        ("id".to_owned(), Value::from(7i64)),
        ("oid".to_owned(), Value::from(Uuid::new_v4())),
        ("user_id".to_owned(), Value::from(1i64)),
        ("type".to_owned(), Value::from("passkey")),
        (
            "data".to_owned(),
            Value::from(serde_json::json!({ "name": "Laptop", "credential_id": "AA", "key": {} })),
        ),
        (
            "expires_at".to_owned(),
            Option::<crate::database::timestamp::DbTimestamp>::None.into(),
        ),
        ("created_at".to_owned(), Value::from(now)),
        (
            "updated_at".to_owned(),
            Option::<crate::database::timestamp::DbTimestamp>::None.into(),
        ),
    ])
}

#[tokio::test]
async fn recovery_consumption_uses_the_same_account_lock_as_mfa_mutations() {
    let owner = Uuid::new_v4();
    let db = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([[BTreeMap::from([("oid".to_owned(), Value::from(owner))])]])
        .append_exec_results([
            MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            },
            MockExecResult {
                rows_affected: 1,
                last_insert_id: 0,
            },
        ])
        .into_connection();
    assert!(
        consume_recovery_code(&db, UserCredentialOid::generate())
            .await
            .unwrap()
    );
    let log = format!("{:?}", db.into_transaction_log());
    assert!(
        log.find("pg_advisory_xact_lock").unwrap() < log.find("DELETE FROM").unwrap(),
        "{log}"
    );
    assert!(
        log.contains("recovery_code") && log.contains("expires_at"),
        "{log}"
    );
}

#[tokio::test]
async fn mfa_removal_is_locked_and_clears_recovery_codes_only_after_the_last_method() {
    for kind in [CredentialType::Otp, CredentialType::Passkey] {
        for remains in [false, true] {
            let mut query_results = vec![vec![id_row(1)]];
            let mut exec_results = Vec::new();
            if kind == CredentialType::Passkey {
                exec_results.push(MockExecResult {
                    rows_affected: 0,
                    last_insert_id: 0,
                });
                let recovery_user = Uuid::new_v4();
                query_results.push(vec![BTreeMap::from([(
                    "oid".to_owned(),
                    Value::from(recovery_user),
                )])]);
                query_results.push(vec![id_row(2)]);
                query_results.push(
                    ManagementScope::ALL
                        .into_iter()
                        .map(|scope| {
                            BTreeMap::from([
                                (
                                    "a_oid".to_owned(),
                                    Value::from(rbac::built_in_permission_oid(scope).as_uuid()),
                                ),
                                ("b_code".to_owned(), Value::from(scope.name())),
                            ])
                        })
                        .collect(),
                );
            }
            exec_results.push(MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            });
            if kind == CredentialType::Passkey {
                query_results.insert(1, vec![deleted_passkey_row()]);
            } else {
                // The deleted authenticator is returned so its seed is
                // deleted with it.
                query_results.insert(1, vec![deleted_otp_row()]);
                exec_results.push(MockExecResult {
                    rows_affected: 1,
                    last_insert_id: 0,
                });
            }
            query_results.push(if remains { vec![id_row(2)] } else { Vec::new() });
            query_results.push(vec![BTreeMap::from([(
                "oid".to_owned(),
                Value::from(Uuid::new_v4()),
            )])]);
            if !remains {
                exec_results.push(MockExecResult {
                    rows_affected: 10,
                    last_insert_id: 0,
                });
            }
            exec_results.push(MockExecResult {
                rows_affected: 1,
                last_insert_id: 0,
            });
            exec_results.push(MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            });
            exec_results.push(MockExecResult {
                rows_affected: 1,
                last_insert_id: 0,
            });
            let db = MockDatabase::new(DatabaseBackend::Postgres)
                .append_query_results(query_results)
                .append_exec_results(exec_results)
                .into_connection();
            let user = UserOid::generate();
            let repo = PgUserCredentialRepository::new(db.clone());
            let deleted = match kind {
                CredentialType::Otp => repo.disable_totp(user).await.unwrap(),
                _ => repo
                    .delete_passkey(user, PasskeyOid::generate())
                    .await
                    .unwrap(),
            };
            assert!(deleted);
            let log = format!("{:?}", db.into_transaction_log());
            assert!(
                log.find("pg_advisory_xact_lock").unwrap() < log.find("DELETE FROM").unwrap(),
                "{log}"
            );
            // A TOTP authenticator's seed is deleted with it.
            let seed = usize::from(kind == CredentialType::Otp);
            assert_eq!(
                log.matches("DELETE FROM").count(),
                if remains { 1 } else { 2 } + seed,
                "{log}"
            );
            if kind == CredentialType::Otp {
                assert!(log.contains(r#"DELETE FROM \"secret\""#), "{log}");
            }
            assert!(
                log.contains("otp") && log.contains("passkey") && log.contains("expires_at"),
                "{log}"
            );
        }
    }
}

#[tokio::test]
async fn adding_mfa_keeps_surviving_codes_without_restoring_consumed_codes() {
    let db = MockDatabase::new(DatabaseBackend::Postgres)
        .append_query_results([[BTreeMap::from([(
            "data".to_owned(),
            recovery_code_row("surviving"),
        )])]])
        .into_connection();
    let txn = db.begin().await.unwrap();
    install_recovery_codes(
        &txn,
        1,
        &[
            recovery_code("surviving"),
            recovery_code("already-consumed"),
        ],
    )
    .await
    .unwrap();
    txn.commit().await.unwrap();
    let log = format!("{:?}", db.into_transaction_log());
    assert!(
        !log.contains("INSERT INTO") && !log.contains("DELETE FROM"),
        "{log}"
    );
}

#[tokio::test]
async fn missing_or_competing_recovery_enrollment_cannot_enable_a_new_mfa_method() {
    for existing in [None, Some("different-batch")] {
        let rows = existing
            .map(|hash| BTreeMap::from([("data".to_owned(), recovery_code_row(hash))]))
            .into_iter()
            .collect::<Vec<_>>();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([rows])
            .into_connection();
        let txn = db.begin().await.unwrap();
        let prepared = existing
            .map(|_| recovery_code("pending-batch"))
            .into_iter()
            .collect::<Vec<_>>();
        assert!(matches!(
            install_recovery_codes(&txn, 1, &prepared)
                .await
                .unwrap_err(),
            UserCredentialRepositoryError::InvalidMfaEnrollment
        ));
        txn.rollback().await.unwrap();
        let log = format!("{:?}", db.into_transaction_log());
        assert!(
            !log.contains("INSERT INTO") && !log.contains("DELETE FROM"),
            "{log}"
        );
    }
}
