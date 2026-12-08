use async_trait::async_trait;
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditChanges, AuditField, AuditRecord},
    authorization::owner::OwnerProtectionError,
    user::{
        CredentialData, CredentialType, OtpCredentialData, PasskeyOid, PasskeyRecord,
        PasskeySummary, Password, RecoveryCodeCredentialData, UserCredential, UserCredentialOid,
        UserOid,
        repository::{
            PasswordReplacement, UserCredentialRepository, UserCredentialRepositoryError,
        },
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
    sea_query::{CaseStatement, Expr, ExprTrait, Func},
};
use uuid::Uuid;

use super::codec::{
    decode_credential_data, decode_password, encode_credential_data, encode_otp, encode_password,
    encode_recovery_code,
};
use crate::database::{
    entity::{
        user::{Column as UserColumn, Entity as UserEntity},
        user_credential::{self, Column as UserCredentialColumn, Entity as UserCredentialEntity},
    },
    query::{json_field, json_text, jsonb_exists, jsonb_set},
    repository::audit,
    repository::{
        authorization::lifecycle::{
            RecoverableAdminError, ensure_recoverable_authorization_administrator,
            lock_owner_lifecycle, withdraw_user_authority_for_enrollment_in_txn,
            withdraw_user_authority_in_txn,
        },
        shared::{lock_user_credentials, unexpired_credential},
    },
    timestamp::{DbTimestamp, ToDb},
};

mod mfa;
mod passkey;
mod password_change;
pub(crate) use password_change::prune_password_history;

/// The live password whose stored hash is still `expected`, whether or not it
/// is marked temporary.
fn current_password(expected: serde_json::Value) -> Condition {
    Condition::all()
        .add(UserCredentialColumn::Type.eq("password"))
        .add(
            Expr::col((user_credential::Entity, UserCredentialColumn::Data))
                .sub("temporary")
                .eq(expected),
        )
        .add(unexpired_credential())
}

/// Replaced passwords kept, expired, for the history check.
fn replaced_passwords() -> Condition {
    Condition::all()
        .add(UserCredentialColumn::Type.eq("password"))
        .add(
            Expr::col((user_credential::Entity, UserCredentialColumn::ExpiresAt))
                .lte(Expr::current_timestamp()),
        )
}

pub struct PgUserCredentialRepository {
    db: DatabaseConnection,
}

/// The audit attribute of a stored credential type.
const fn credential_audit_field(credential_type: CredentialType) -> AuditField {
    match credential_type {
        CredentialType::Password => AuditField::Password,
        CredentialType::Otp => AuditField::Totp,
        CredentialType::RecoveryCode => AuditField::RecoveryCodes,
        CredentialType::Passkey => AuditField::Passkey,
        CredentialType::EmailOtp => AuditField::Email,
    }
}

impl PgUserCredentialRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl UserCredentialRepository for PgUserCredentialRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_user_oid_and_type"))]
    async fn find_by_user_oid_and_type(
        &self,
        user_oid: UserOid,
        credential_type: CredentialType,
    ) -> Result<Vec<UserCredential>, UserCredentialRepositoryError> {
        if credential_type == CredentialType::EmailOtp {
            return Ok(Vec::new());
        }
        let rows = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .inner_join(UserCredentialEntity)
            .filter(UserCredentialColumn::Type.eq(credential_type.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .select_only()
            .columns([
                UserCredentialColumn::Id,
                UserCredentialColumn::Oid,
                UserCredentialColumn::UserId,
                UserCredentialColumn::Type,
                UserCredentialColumn::Data,
                UserCredentialColumn::CreatedAt,
                UserCredentialColumn::UpdatedAt,
                UserCredentialColumn::ExpiresAt,
            ])
            .into_model::<user_credential::Model>()
            .all(&self.db)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?;

        rows.into_iter()
            .map(|m| {
                Ok(UserCredential {
                    oid: UserCredentialOid::from_uuid(m.oid),
                    r#type: credential_type,
                    data: decode_credential_data(credential_type, m.data)?,
                })
            })
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "active_credential_types"))]
    async fn active_credential_types(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<CredentialType>, UserCredentialRepositoryError> {
        let rows = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .inner_join(UserCredentialEntity)
            .filter(UserCredentialColumn::Type.is_in([
                CredentialType::Password.as_ref(),
                CredentialType::Otp.as_ref(),
                CredentialType::RecoveryCode.as_ref(),
            ]))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .select_only()
            .distinct()
            .column(UserCredentialColumn::Type)
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?;

        Ok([
            CredentialType::Password,
            CredentialType::Otp,
            CredentialType::RecoveryCode,
        ]
        .into_iter()
        .filter(|kind| rows.iter().any(|value| value == kind.as_ref()))
        .collect())
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "count_active_by_user_oid_and_type"))]
    async fn count_active_by_user_oid_and_type(
        &self,
        user_oid: UserOid,
        credential_type: CredentialType,
    ) -> Result<usize, UserCredentialRepositoryError> {
        if credential_type == CredentialType::EmailOtp {
            return Ok(0);
        }
        let count = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .inner_join(UserCredentialEntity)
            .filter(UserCredentialColumn::Type.eq(credential_type.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .select_only()
            .column(UserCredentialColumn::Id)
            .count(&self.db)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_password_by_oid"))]
    async fn update_password_by_oid(
        &self,
        credential_oid: UserCredentialOid,
        expected: &Password,
        password: &Password,
    ) -> Result<(), UserCredentialRepositoryError> {
        let new_data = encode_password(password)?;
        let expected_data = encode_password(expected)?;

        let data = (user_credential::Entity, UserCredentialColumn::Data);
        let replaced = CaseStatement::new()
            .case(
                jsonb_exists(data, &[], "temporary"),
                Expr::expr(Func::cust("jsonb_set").args([
                    Expr::value(new_data.clone()),
                    Expr::value(vec!["temporary".to_owned()]).cast_as("text[]"),
                    json_field(data, "temporary"),
                    Expr::value(true),
                ])),
            )
            .finally(Expr::value(new_data));
        let result = UserCredentialEntity::update_many()
            .col_expr(UserCredentialColumn::Data, replaced.into())
            .filter(UserCredentialColumn::Oid.eq(credential_oid.as_uuid()))
            .filter(current_password(expected_data))
            .exec(&self.db)
            .await
            .map_err(|e| UserCredentialRepositoryError::UpdatePasswordFailed(Box::new(e)))?;
        if result.rows_affected != 1 {
            return Err(UserCredentialRepositoryError::CredentialNotFound);
        }
        Ok(())
    }

    async fn replace_password(
        &self,
        user: UserOid,
        credential: UserCredentialOid,
        expected: &Password,
        password: &Password,
        replacement: PasswordReplacement,
    ) -> Result<u32, UserCredentialRepositoryError> {
        self.change_password_transaction(user, credential, expected, password, replacement)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "password_history"))]
    async fn password_history(
        &self,
        user: UserOid,
        limit: u32,
    ) -> Result<Vec<Password>, UserCredentialRepositoryError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let fail = |error| UserCredentialRepositoryError::QueryFailed(Box::new(error));
        UserCredentialEntity::find()
            .select_only()
            .column(UserCredentialColumn::Data)
            .inner_join(UserEntity)
            .filter(UserColumn::Oid.eq(user.as_uuid()))
            .filter(replaced_passwords())
            .order_by_desc(UserCredentialColumn::ExpiresAt)
            .order_by_desc(UserCredentialColumn::Id)
            .limit(u64::from(limit))
            .into_tuple::<serde_json::Value>()
            .all(&self.db)
            .await
            .map_err(fail)?
            .into_iter()
            .map(decode_password)
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "password_set_at"))]
    async fn password_set_at(
        &self,
        user: UserOid,
    ) -> Result<Option<Timestamp>, UserCredentialRepositoryError> {
        let fail = |error| UserCredentialRepositoryError::QueryFailed(Box::new(error));
        let set_at = UserCredentialEntity::find()
            .select_only()
            .columns([
                UserCredentialColumn::UpdatedAt,
                UserCredentialColumn::CreatedAt,
            ])
            .inner_join(UserEntity)
            .filter(UserColumn::Oid.eq(user.as_uuid()))
            .filter(UserCredentialColumn::Type.eq("password"))
            .filter(unexpired_credential())
            .order_by_desc(UserCredentialColumn::Id)
            .into_tuple::<(Option<DbTimestamp>, DbTimestamp)>()
            .one(&self.db)
            .await
            .map_err(fail)?;
        Ok(set_at.map(|(updated_at, created_at)| updated_at.unwrap_or(created_at).into()))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "consume_totp_counter"))]
    async fn consume_totp_counter(
        &self,
        credential_oid: UserCredentialOid,
        counter: u64,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let counter = i64::try_from(counter)
            .map_err(|error| UserCredentialRepositoryError::ConsumeTotpFailed(Box::new(error)))?;
        let result = UserCredentialEntity::update_many()
            .col_expr(
                UserCredentialColumn::Data,
                jsonb_set(
                    (user_credential::Entity, UserCredentialColumn::Data),
                    "last_used_counter",
                    Func::cust("to_jsonb").arg(Expr::value(counter).cast_as("bigint")),
                ),
            )
            .col_expr(
                UserCredentialColumn::UpdatedAt,
                Expr::value(Some(Timestamp::now().to_db())),
            )
            .filter(UserCredentialColumn::Oid.eq(credential_oid.as_uuid()))
            .filter(UserCredentialColumn::Type.eq(CredentialType::Otp.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .filter(
                Expr::expr(Func::coalesce([
                    json_text(
                        (user_credential::Entity, UserCredentialColumn::Data),
                        "last_used_counter",
                    )
                    .cast_as("bigint"),
                    Expr::value(-1_i64),
                ]))
                .lt(counter),
            )
            .exec(&self.db)
            .await
            .map_err(|error| UserCredentialRepositoryError::ConsumeTotpFailed(Box::new(error)))?;
        Ok(result.rows_affected == 1)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "replace_by_user_oid"))]
    async fn replace_by_user_oid(
        &self,
        user_oid: UserOid,
        replacements: Vec<(CredentialType, Vec<CredentialData>)>,
    ) -> Result<(), UserCredentialRepositoryError> {
        let replaced_types: Vec<CredentialType> = replacements
            .iter()
            .map(|(credential_type, _)| *credential_type)
            .collect();
        let touches_login_credential = replacements.iter().any(|(credential_type, _)| {
            matches!(
                credential_type,
                CredentialType::Password | CredentialType::Passkey
            )
        });
        let replacements = replacements
            .into_iter()
            .map(|(credential_type, data)| {
                if data
                    .iter()
                    .any(|value| value.credential_type() != credential_type)
                {
                    return Err(UserCredentialRepositoryError::CredentialTypeMismatch(
                        credential_type,
                    ));
                }
                let serialized = data
                    .iter()
                    .map(encode_credential_data)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((credential_type.as_ref().to_owned(), serialized))
            })
            .collect::<Result<Vec<_>, UserCredentialRepositoryError>>()?;
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        if touches_login_credential {
            lock_owner_lifecycle(&txn)
                .await
                .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        }
        lock_user_credentials(&txn, user_oid)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        let user = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .one(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        let mut authority_changed = false;
        for (credential_type, serialized) in replacements {
            let affects_authority =
                matches!(credential_type.as_str(), "password" | "passkey" | "otp");
            let deleted = UserCredentialEntity::delete_many()
                .filter(UserCredentialColumn::UserId.eq(user.id))
                .filter(UserCredentialColumn::Type.eq(&credential_type))
                .exec(&txn)
                .await
                .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?
                .rows_affected
                > 0;
            if affects_authority && (deleted || !serialized.is_empty()) {
                authority_changed = true;
            }
            for value in serialized {
                user_credential::ActiveModel {
                    oid: Set(Uuid::new_v4()),
                    user_id: Set(user.id),
                    r#type: Set(credential_type.clone()),
                    data: Set(value),
                    expires_at: Set(None),
                    created_at: Set(Timestamp::now().into()),
                    ..Default::default()
                }
                .insert(&txn)
                .await
                .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
            }
        }
        if touches_login_credential {
            match ensure_recoverable_authorization_administrator(&txn).await {
                Ok(()) => {}
                Err(RecoverableAdminError::LastRecoverableAdministrator) => {
                    return Err(UserCredentialRepositoryError::ReplaceFailed(Box::new(
                        OwnerProtectionError::LastOwnerProtected,
                    )));
                }
                Err(RecoverableAdminError::Storage(error)) => {
                    return Err(UserCredentialRepositoryError::ReplaceFailed(Box::new(
                        error,
                    )));
                }
            }
        }
        if authority_changed {
            withdraw_user_authority_in_txn(&txn, user.id)
                .await
                .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        }
        let mut replaced = AuditChanges::new();
        for credential_type in &replaced_types {
            replaced.secret(credential_audit_field(*credential_type));
        }
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountCredentialReplace, user_oid.as_uuid())
                .default_actor(AuditActor::user(user_oid.as_uuid()))
                .changes(replaced),
        )
        .await
        .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        txn.commit()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        Ok(())
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "enable_totp_if_disabled"))]
    async fn enable_totp_if_disabled(
        &self,
        user_oid: UserOid,
        otp: OtpCredentialData,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        enrolling_login: Option<identity_domain::authentication::LoginOid>,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let otp = encode_otp(&otp)?;
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        lock_user_credentials(&txn, user_oid)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        let user = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .one(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        let totp_exists = UserCredentialEntity::find()
            .select_only()
            .column(UserCredentialColumn::Id)
            .filter(UserCredentialColumn::UserId.eq(user.id))
            .filter(UserCredentialColumn::Type.eq(CredentialType::Otp.as_ref()))
            .filter(
                Condition::any()
                    .add(UserCredentialColumn::ExpiresAt.is_null())
                    .add(UserCredentialColumn::ExpiresAt.gt(Timestamp::now().to_db())),
            )
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?
            .is_some();
        if totp_exists {
            txn.commit()
                .await
                .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
            return Ok(false);
        }
        mfa::install_recovery_codes(&txn, user.id, &recovery_codes).await?;
        UserCredentialEntity::delete_many()
            .filter(UserCredentialColumn::UserId.eq(user.id))
            .filter(UserCredentialColumn::Type.eq(CredentialType::Otp.as_ref()))
            .exec(&txn)
            .await
            .map_err(|error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error)))?;
        user_credential::ActiveModel {
            oid: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            r#type: Set(CredentialType::Otp.to_string()),
            data: Set(otp),
            expires_at: Set(None),
            created_at: Set(Timestamp::now().into()),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        withdraw_user_authority_for_enrollment_in_txn(
            &txn,
            user.id,
            enrolling_login.map(|oid| oid.as_uuid()),
        )
        .await
        .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountTotpEnable, user_oid.as_uuid())
                .default_actor(AuditActor::user(user_oid.as_uuid()))
                .with_changes(|changes| {
                    changes
                        .secret(AuditField::Totp)
                        .secret(AuditField::RecoveryCodes);
                }),
        )
        .await
        .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        txn.commit()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        Ok(true)
    }

    async fn disable_totp(&self, user_oid: UserOid) -> Result<bool, UserCredentialRepositoryError> {
        mfa::disable_totp(&self.db, user_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "replace_recovery_codes_if_mfa_enabled"))]
    async fn replace_recovery_codes_if_mfa_enabled(
        &self,
        user_oid: UserOid,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let serialized = recovery_codes
            .iter()
            .map(encode_recovery_code)
            .collect::<Result<Vec<_>, _>>()?;
        let txn = self
            .db
            .begin()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        lock_user_credentials(&txn, user_oid)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        let user = UserEntity::find()
            .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
            .one(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::QueryFailed(Box::new(e)))?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        if !mfa::has_active_mfa(&txn, user.id).await? {
            txn.commit()
                .await
                .map_err(|error| UserCredentialRepositoryError::ReplaceFailed(Box::new(error)))?;
            return Ok(false);
        }
        UserCredentialEntity::delete_many()
            .filter(UserCredentialColumn::UserId.eq(user.id))
            .filter(UserCredentialColumn::Type.eq(CredentialType::RecoveryCode.as_ref()))
            .exec(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        for value in serialized {
            user_credential::ActiveModel {
                oid: Set(Uuid::new_v4()),
                user_id: Set(user.id),
                r#type: Set(CredentialType::RecoveryCode.to_string()),
                data: Set(value),
                expires_at: Set(None),
                created_at: Set(Timestamp::now().into()),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        }
        audit::record(
            &txn,
            AuditRecord::success(
                AuditAction::AccountRecoveryCodeRegenerate,
                user_oid.as_uuid(),
            )
            .default_actor(AuditActor::user(user_oid.as_uuid()))
            .with_changes(|changes| {
                changes.secret(AuditField::RecoveryCodes);
            }),
        )
        .await
        .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        txn.commit()
            .await
            .map_err(|e| UserCredentialRepositoryError::ReplaceFailed(Box::new(e)))?;
        Ok(true)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "consume_recovery_code_by_oid"))]
    async fn consume_recovery_code_by_oid(
        &self,
        credential_oid: UserCredentialOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        mfa::consume_recovery_code(&self.db, credential_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "has_active_passkeys"))]
    async fn has_active_passkeys(
        &self,
        user_oid: UserOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        self.has_active_passkeys_impl(user_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_passkey_summaries"))]
    async fn list_passkey_summaries(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<PasskeySummary>, UserCredentialRepositoryError> {
        self.list_passkey_summaries_impl(user_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_passkey_records"))]
    async fn list_passkey_records(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<PasskeyRecord>, UserCredentialRepositoryError> {
        self.list_passkey_records_impl(user_oid).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "insert_passkey"))]
    async fn insert_passkey(
        &self,
        user_oid: UserOid,
        record: PasskeyRecord,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        enrolling_login: Option<identity_domain::authentication::LoginOid>,
    ) -> Result<(), UserCredentialRepositoryError> {
        self.insert_passkey_impl(user_oid, record, recovery_codes, enrolling_login)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_passkey"))]
    async fn update_passkey(
        &self,
        user_oid: UserOid,
        before: &PasskeyRecord,
        after: &PasskeyRecord,
    ) -> Result<bool, UserCredentialRepositoryError> {
        self.update_passkey_impl(user_oid, before, after).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "delete_passkey"))]
    async fn delete_passkey(
        &self,
        user_oid: UserOid,
        passkey_oid: PasskeyOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        self.delete_passkey_impl(user_oid, passkey_oid).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use identity_domain::user::{
        CredentialData, CredentialType, OtpAlgorithm, OtpCredentialData, UserCredentialOid,
        UserOid,
        repository::{UserCredentialRepository, UserCredentialRepositoryError},
    };
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
    use serde_json::json;
    use uuid::Uuid;

    use super::PgUserCredentialRepository;
    use crate::database::entity::user_credential;

    #[tokio::test]
    async fn consume_totp_counter_reports_a_replay_when_no_row_is_updated() {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_exec_results([MockExecResult {
                last_insert_id: 0,
                rows_affected: 0,
            }])
            .into_connection();
        let repo = PgUserCredentialRepository::new(db);

        let consumed = repo
            .consume_totp_counter(UserCredentialOid::generate(), 42)
            .await
            .unwrap();

        assert!(!consumed);
    }

    #[tokio::test]
    async fn replacements_reject_data_that_does_not_match_the_declared_type() {
        let db = MockDatabase::new(DatabaseBackend::Postgres).into_connection();
        let repo = PgUserCredentialRepository::new(db);
        let otp = OtpCredentialData {
            secret: "secret".to_owned(),
            algorithm: OtpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            last_used_counter: None,
        };

        let error = repo
            .replace_by_user_oid(
                UserOid::generate(),
                vec![(CredentialType::Password, vec![CredentialData::Otp(otp)])],
            )
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            UserCredentialRepositoryError::CredentialTypeMismatch(CredentialType::Password)
        ));
    }

    #[tokio::test]
    async fn corrupt_credential_payload_is_not_treated_as_missing() {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[user_credential::Model {
                id: 1,
                oid: Uuid::new_v4(),
                user_id: 1,
                r#type: "password".to_owned(),
                data: json!({"unexpected": true}),
                expires_at: None,
                created_at: Timestamp::now().into(),
                updated_at: None,
            }]])
            .into_connection();
        let repo = PgUserCredentialRepository::new(db);

        let error = repo
            .find_by_user_oid_and_type(UserOid::generate(), CredentialType::Password)
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            UserCredentialRepositoryError::CorruptedData { .. }
        ));
    }

    #[tokio::test]
    async fn active_credential_types_queries_distinct_types_without_reading_payload() {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[
                BTreeMap::from([("type", Value::from("recovery_code"))]),
                BTreeMap::from([("type", Value::from("password"))]),
            ]])
            .into_connection();
        let repo = PgUserCredentialRepository::new(db.clone());

        let types = repo
            .active_credential_types(UserOid::generate())
            .await
            .unwrap();

        assert_eq!(
            types,
            vec![CredentialType::Password, CredentialType::RecoveryCode]
        );
        let log = db.into_transaction_log();
        let sql = format!("{:?}", log[0]);
        assert!(sql.contains("DISTINCT"), "{sql}");
        assert!(sql.contains(r#"\"type\""#), "{sql}");
        assert!(!sql.contains(r#"\"data\""#), "{sql}");
    }

    #[tokio::test]
    async fn count_active_by_user_oid_and_type_counts_without_reading_payload() {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[BTreeMap::from([("num_items", Value::from(3_i64))])]])
            .append_query_results([[BTreeMap::from([("num_items", Value::from(1_i64))])]])
            .into_connection();
        let repo = PgUserCredentialRepository::new(db.clone());
        let user_oid = UserOid::generate();

        let count = repo
            .count_active_by_user_oid_and_type(user_oid, CredentialType::RecoveryCode)
            .await
            .unwrap();
        let has_passkey = repo.has_active_passkeys(user_oid).await.unwrap();

        assert_eq!(count, 3);
        assert!(has_passkey);
        let log = db.into_transaction_log();
        for entry in log {
            let sql = format!("{entry:?}");
            assert!(sql.contains("COUNT"), "{sql}");
            assert!(!sql.contains(r#"\"data\""#), "{sql}");
        }
    }
}
