use super::*;
use identity_domain::{authorization::ManagementScope, rbac};
use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
use std::collections::BTreeMap;

fn id_row(id: i64) -> BTreeMap<String, Value> {
    BTreeMap::from([("id".to_owned(), id.into())])
}

fn deleted_passkey_row() -> BTreeMap<String, Value> {
    let now = chrono::Utc::now().fixed_offset();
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
            Value::ChronoDateTimeWithTimeZone(None),
        ),
        ("created_at".to_owned(), Value::from(now)),
        (
            "updated_at".to_owned(),
            Value::ChronoDateTimeWithTimeZone(None),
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
        consume_recovery_code(&db, UserCredentialOid(Uuid::new_v4()))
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
                // Lifecycle advisory lock before the credential lock and delete.
                exec_results.push(MockExecResult {
                    rows_affected: 0,
                    last_insert_id: 0,
                });
                let recovery_user = Uuid::new_v4();
                // Recovery candidates, then the candidate's id and held scopes.
                // Mock rows order their columns by name.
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
                                    Value::from(rbac::built_in_permission_oid(scope).0),
                                ),
                                ("b_code".to_owned(), Value::from(scope.name())),
                            ])
                        })
                        .collect(),
                );
                query_results.push(vec![BTreeMap::from([
                    ("kind".to_owned(), Value::from("subject")),
                    (
                        "payload".to_owned(),
                        Value::from(serde_json::json!([recovery_user, true, false, null])),
                    ),
                ])]);
            }
            exec_results.push(MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            });
            if kind == CredentialType::Passkey {
                // The passkey delete returns the removed row so its name can
                // label the audit record; it runs right after the user lookup.
                query_results.insert(1, vec![deleted_passkey_row()]);
            } else {
                exec_results.push(MockExecResult {
                    rows_affected: 1,
                    last_insert_id: 0,
                });
            }
            query_results.push(if remains { vec![id_row(2)] } else { Vec::new() });
            // The subject whose artifacts are withdrawn.
            query_results.push(vec![BTreeMap::from([(
                "oid".to_owned(),
                Value::from(Uuid::new_v4()),
            )])]);
            if !remains {
                // Recovery codes go with the last method.
                exec_results.push(MockExecResult {
                    rows_affected: 10,
                    last_insert_id: 0,
                });
            }
            // Authority withdrawal rotates the user CAS UUID and tombstones
            // existing artifacts before the semantic audit insert.
            exec_results.push(MockExecResult {
                rows_affected: 1,
                last_insert_id: 0,
            });
            exec_results.push(MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            });
            // Semantic audit insert appended after the successful mutation.
            exec_results.push(MockExecResult {
                rows_affected: 1,
                last_insert_id: 0,
            });
            let db = MockDatabase::new(DatabaseBackend::Postgres)
                .append_query_results(query_results)
                .append_exec_results(exec_results)
                .into_connection();
            let user = UserOid(Uuid::new_v4());
            let repo = UserCredentialRepositoryImpl::new(db.clone());
            let deleted = match kind {
                CredentialType::Otp => UserCredentialRepository::disable_totp(&repo, user)
                    .await
                    .unwrap(),
                _ => PasskeyCredentialRepository::delete(&repo, user, Uuid::new_v4())
                    .await
                    .unwrap(),
            };
            assert!(deleted);
            let log = format!("{:?}", db.into_transaction_log());
            assert!(
                log.find("pg_advisory_xact_lock").unwrap() < log.find("DELETE FROM").unwrap(),
                "{log}"
            );
            assert_eq!(
                log.matches("DELETE FROM").count(),
                if remains { 1 } else { 2 },
                "{log}"
            );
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
            Value::from(serde_json::json!({"hash":"surviving"})),
        )])]])
        .into_connection();
    let txn = db.begin().await.unwrap();
    install_recovery_codes(
        &txn,
        1,
        &[
            RecoveryCodeCredentialData {
                hash: "surviving".to_owned(),
            },
            RecoveryCodeCredentialData {
                hash: "already-consumed".to_owned(),
            },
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
            .map(|hash| {
                BTreeMap::from([(
                    "data".to_owned(),
                    Value::from(serde_json::json!({"hash":hash})),
                )])
            })
            .into_iter()
            .collect::<Vec<_>>();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([rows])
            .into_connection();
        let txn = db.begin().await.unwrap();
        let prepared = existing
            .map(|_| RecoveryCodeCredentialData {
                hash: "pending-batch".to_owned(),
            })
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
