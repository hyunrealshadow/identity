//! Passkey operations for [`PgUserCredentialRepository`].

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditField, AuditRecord},
    user::{
        CredentialType, MAX_PASSKEYS_PER_USER, PasskeyOid, PasskeyRecord, PasskeySummary,
        RecoveryCodeCredentialData, UserOid,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, EntityTrait, QueryFilter, QuerySelect, QueryTrait,
    Set, TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use super::{
    super::codec::{
        decode_passkey_data, decode_passkey_record, decode_passkey_summary, encode_passkey_record,
    },
    PgUserCredentialRepository, mfa,
};
use crate::database::{
    entity::{
        user::{Column as UserColumn, Entity as UserEntity},
        user_credential::{self, Column as UserCredentialColumn, Entity as UserCredentialEntity},
    },
    query::json_text,
    repository::audit,
    repository::{
        authorization::lifecycle::{
            RecoverableAdminError, ensure_recoverable_authorization_administrator,
            lock_owner_lifecycle, withdraw_user_authority_for_enrollment_in_txn,
            withdraw_user_authority_in_txn,
        },
        shared::{lock_user_credentials, unexpired_credential},
    },
    timestamp::ToDb,
};

impl PgUserCredentialRepository {
    pub(super) async fn has_active_passkeys_impl(
        &self,
        user: UserOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(self
            .count_active_by_user_oid_and_type(user, CredentialType::Passkey)
            .await?
            > 0)
    }

    /// List Passkey metadata without reading `data->'key'` or full `data` JSONB.
    pub(super) async fn list_passkey_summaries_impl(
        &self,
        user: UserOid,
    ) -> Result<Vec<PasskeySummary>, UserCredentialRepositoryError> {
        let data = (user_credential::Entity, UserCredentialColumn::Data);
        let rows = UserEntity::find()
            .filter(UserColumn::Oid.eq(user.as_uuid()))
            .inner_join(UserCredentialEntity)
            .filter(UserCredentialColumn::Type.eq(CredentialType::Passkey.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .select_only()
            .column(UserCredentialColumn::Oid)
            .expr(json_text(data, "name"))
            .expr(json_text(data, "credential_id"))
            .into_tuple::<(Uuid, Option<String>, Option<String>)>()
            .all(&self.db)
            .await
            .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))?;

        rows.into_iter()
            .map(|(oid, name, credential_id)| decode_passkey_summary(oid, name, credential_id))
            .collect()
    }

    pub(super) async fn list_passkey_records_impl(
        &self,
        user: UserOid,
    ) -> Result<Vec<PasskeyRecord>, UserCredentialRepositoryError> {
        let rows = UserEntity::find()
            .filter(UserColumn::Oid.eq(user.as_uuid()))
            .inner_join(UserCredentialEntity)
            .filter(UserCredentialColumn::Type.eq(CredentialType::Passkey.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .select_only()
            .columns([UserCredentialColumn::Oid, UserCredentialColumn::Data])
            .into_tuple::<(Uuid, serde_json::Value)>()
            .all(&self.db)
            .await
            .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))?;

        rows.into_iter()
            .map(|(oid, data)| decode_passkey_record(oid, data))
            .collect()
    }

    pub(super) async fn insert_passkey_impl(
        &self,
        user_oid: UserOid,
        record: PasskeyRecord,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        enrolling_login: Option<identity_domain::authentication::LoginOid>,
    ) -> Result<(), UserCredentialRepositoryError> {
        let fail = |error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error));
        let txn = self.db.begin().await.map_err(fail)?;
        lock_user_credentials(&txn, user_oid).await.map_err(fail)?;
        let user_id = UserEntity::find()
            .select_only()
            .column(UserColumn::Id)
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        let existing = UserCredentialEntity::find()
            .select_only()
            .column(UserCredentialColumn::Id)
            .filter(UserCredentialColumn::UserId.eq(user_id))
            .filter(UserCredentialColumn::Type.eq(CredentialType::Passkey.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .limit(MAX_PASSKEYS_PER_USER as u64)
            .into_tuple::<i64>()
            .all(&txn)
            .await
            .map_err(fail)?;
        if existing.len() >= MAX_PASSKEYS_PER_USER {
            return Err(UserCredentialRepositoryError::PasskeyLimitReached {
                max: MAX_PASSKEYS_PER_USER,
            });
        }
        mfa::install_recovery_codes(&txn, user_id, &recovery_codes).await?;
        let passkey_oid = record.summary.oid.as_uuid();
        let data = encode_passkey_record(&record)?;
        user_credential::ActiveModel {
            oid: Set(passkey_oid),
            user_id: Set(user_id),
            r#type: Set(CredentialType::Passkey.to_string()),
            data: Set(data),
            expires_at: Set(None),
            created_at: Set(Timestamp::now().into()),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(fail)?;
        withdraw_user_authority_for_enrollment_in_txn(
            &txn,
            user_id,
            enrolling_login.map(|oid| oid.as_uuid()),
        )
        .await
        .map_err(fail)?;
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountPasskeyAdd, passkey_oid)
                .label(record.summary.name.as_str().to_owned())
                .default_actor(AuditActor::user(user_oid.as_uuid())),
        )
        .await
        .map_err(fail)?;
        txn.commit().await.map_err(fail)
    }

    pub(super) async fn update_passkey_impl(
        &self,
        user: UserOid,
        before: &PasskeyRecord,
        after: &PasskeyRecord,
    ) -> Result<bool, UserCredentialRepositoryError> {
        if before.summary.oid != after.summary.oid
            || before.summary.credential_id != after.summary.credential_id
        {
            return Ok(false);
        }
        let fail = |error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error));
        let before_data = encode_passkey_record(before)?;
        let after_data = encode_passkey_record(after)?;
        let txn = self.db.begin().await.map_err(fail)?;
        let result = UserCredentialEntity::update_many()
            .col_expr(UserCredentialColumn::Data, Expr::value(after_data))
            .col_expr(UserCredentialColumn::UpdatedAt, Expr::current_timestamp())
            .filter(UserCredentialColumn::Oid.eq(before.summary.oid.as_uuid()))
            .filter(
                UserCredentialColumn::UserId.in_subquery(
                    UserEntity::find()
                        .select_only()
                        .column(UserColumn::Id)
                        .filter(UserColumn::Oid.eq(user.as_uuid()))
                        .into_query(),
                ),
            )
            .filter(UserCredentialColumn::Type.eq("passkey"))
            .filter(UserCredentialColumn::Data.eq(before_data))
            .filter(unexpired_credential())
            .exec(&txn)
            .await
            .map_err(fail)?;
        let updated = result.rows_affected == 1;
        if updated {
            audit::record(
                &txn,
                AuditRecord::success(
                    AuditAction::AccountPasskeyUpdate,
                    before.summary.oid.as_uuid(),
                )
                .label(after.summary.name.as_str().to_owned())
                .default_actor(AuditActor::user(user.as_uuid()))
                .with_changes(|changes| {
                    changes.diff(
                        AuditField::Name,
                        before.summary.name.as_str(),
                        after.summary.name.as_str(),
                    );
                }),
            )
            .await
            .map_err(fail)?;
        }
        txn.commit().await.map_err(fail)?;
        Ok(updated)
    }

    pub(super) async fn delete_passkey_impl(
        &self,
        user: UserOid,
        passkey_oid: PasskeyOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let fail = |error| UserCredentialRepositoryError::DeleteFailed(Box::new(error));
        let txn = self.db.begin().await.map_err(fail)?;
        lock_owner_lifecycle(&txn).await.map_err(fail)?;
        lock_user_credentials(&txn, user).await.map_err(fail)?;
        let user_id = UserEntity::find()
            .select_only()
            .column(UserColumn::Id)
            .filter(UserColumn::Oid.eq(user.as_uuid()))
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(|error| UserCredentialRepositoryError::QueryFailed(Box::new(error)))?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        let removed = UserCredentialEntity::delete_many()
            .filter(UserCredentialColumn::UserId.eq(user_id))
            .filter(UserCredentialColumn::Oid.eq(passkey_oid.as_uuid()))
            .filter(UserCredentialColumn::Type.eq(CredentialType::Passkey.as_ref()))
            .exec_with_returning(&txn)
            .await
            .map_err(fail)?
            .into_iter()
            .next();
        let deleted = removed.is_some();
        if let Some(removed) = removed {
            ensure_recoverable_authorization_administrator(&txn)
                .await
                .map_err(|error| match error {
                    RecoverableAdminError::LastRecoverableAdministrator => {
                        UserCredentialRepositoryError::LastOwnerProtected
                    }
                    RecoverableAdminError::Storage(error) => fail(error),
                })?;
            mfa::clear_recovery_codes_without_mfa(&txn, user_id).await?;
            withdraw_user_authority_in_txn(&txn, user_id)
                .await
                .map_err(fail)?;
            let name = decode_passkey_data(removed.data)
                .map(|data| data.name.into_inner())
                .ok();
            let mut record =
                AuditRecord::success(AuditAction::AccountPasskeyRemove, passkey_oid.as_uuid())
                    .default_actor(AuditActor::user(user.as_uuid()));
            if let Some(name) = name {
                record = record.label(name);
            }
            audit::record(&txn, record).await.map_err(fail)?;
        }
        txn.commit().await.map_err(fail)?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use identity_domain::user::{
        MAX_PASSKEYS_PER_USER, OpaquePasskeyKey, PasskeyCredentialId, PasskeyName, PasskeyOid,
        PasskeyRecord, PasskeySummary, UserOid,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    };
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
    use serde_json::json;
    use uuid::Uuid;

    use crate::database::{
        entity::user_credential,
        repository::user::{PgUserCredentialRepository, codec::encode_passkey_record},
    };

    #[tokio::test]
    async fn list_passkey_summaries_sql_projects_only_metadata_and_never_reads_key() {
        let oid = Uuid::new_v4();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[BTreeMap::from([
                ("a_oid".to_owned(), Value::from(oid)),
                ("b_name".to_owned(), Value::from("YubiKey")),
                ("c_credential_id".to_owned(), Value::from("cred_abc123")),
            ])]])
            .into_connection();
        let repo = PgUserCredentialRepository::new(db.clone());

        let summaries = repo
            .list_passkey_summaries(UserOid::generate())
            .await
            .unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].oid.as_uuid(), oid);
        assert_eq!(summaries[0].name.as_str(), "YubiKey");
        assert_eq!(summaries[0].credential_id.as_str(), "cred_abc123");

        let log = db.into_transaction_log();
        let sql = format!("{:?}", log[0]);
        assert!(sql.contains("name"), "{sql}");
        assert!(sql.contains("credential_id"), "{sql}");
        assert!(sql.contains(r#"\"data\" ->> $1"#), "{sql}");
        assert!(sql.contains(r#"\"data\" ->> $2"#), "{sql}");
        assert!(!sql.contains("\"key\""), "{sql}");
        assert!(!sql.contains(r#"\"data\","#), "{sql}");
        assert!(!sql.contains(r#"\"data\" FROM"#), "{sql}");
    }

    #[tokio::test]
    async fn passkey_insert_checks_the_active_limit_under_the_credential_lock() {
        for count in [MAX_PASSKEYS_PER_USER - 1, MAX_PASSKEYS_PER_USER] {
            let user = UserOid::generate();
            let record = PasskeyRecord {
                summary: PasskeySummary {
                    oid: PasskeyOid::generate(),
                    credential_id: PasskeyCredentialId::new("new-key").unwrap(),
                    name: PasskeyName::new("Laptop").unwrap(),
                },
                key: OpaquePasskeyKey::new(b"{}".as_slice()),
            };
            let id_row = |id: i64| BTreeMap::from([("id".to_owned(), Value::BigInt(Some(id)))]);
            let mut exec_results = vec![MockExecResult {
                rows_affected: 0,
                last_insert_id: 0,
            }];
            if count < MAX_PASSKEYS_PER_USER {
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
            }
            let db = MockDatabase::new(DatabaseBackend::Postgres)
                .append_exec_results(exec_results)
                .append_query_results([
                    vec![id_row(7)],
                    (0..count).map(|id| id_row(id as i64)).collect(),
                ])
                .append_query_results([[BTreeMap::from([(
                    "data".to_owned(),
                    Value::from(json!({"secret": {
                        "algorithm": "argon2",
                        "hash": "existing",
                        "salt": "test-salt",
                        "options": {
                            "variant": "id",
                            "version": "1.3",
                            "time_cost": 2,
                            "memory_cost": 19456,
                            "parallelism": 1,
                        },
                    }})),
                )])]])
                .append_query_results([[user_credential::Model {
                    id: 42,
                    oid: record.summary.oid.as_uuid(),
                    user_id: 7,
                    r#type: "passkey".to_owned(),
                    data: encode_passkey_record(&record).unwrap(),
                    expires_at: None,
                    created_at: Timestamp::now().into(),
                    updated_at: None,
                }]])
                .append_query_results([[BTreeMap::from([(
                    "oid".to_owned(),
                    Value::from(user.as_uuid()),
                )])]])
                .into_connection();
            let result = PgUserCredentialRepository::new(db.clone())
                .insert_passkey(user, record, Vec::new(), None)
                .await;
            if count < MAX_PASSKEYS_PER_USER {
                result.unwrap();
            } else {
                assert!(matches!(
                    result.unwrap_err(),
                    UserCredentialRepositoryError::PasskeyLimitReached {
                        max: MAX_PASSKEYS_PER_USER
                    }
                ));
            }
            let sql = format!("{:?}", db.into_transaction_log());
            assert!(
                sql.find("pg_advisory_xact_lock").unwrap() < sql.find("user_credential").unwrap(),
                "{sql}"
            );
            assert!(
                sql.contains("expires_at")
                    && sql.contains("IS NULL")
                    && sql.contains("user_id")
                    && sql.contains("passkey"),
                "{sql}"
            );
            assert_eq!(
                sql.contains("INSERT INTO"),
                count < MAX_PASSKEYS_PER_USER,
                "{sql}"
            );
        }
    }
}
