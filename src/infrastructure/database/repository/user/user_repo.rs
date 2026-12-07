use async_trait::async_trait;
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    user::{
        Password, User, UserOid,
        normalization::normalize_identifier,
        repository::{
            CreateUserTransaction, RevokeUserSessionsTransaction, SendUserInvitationTransaction,
            UpdateUserTransaction, UserFilter, UserIdentifierUpdate, UserInvitationOutcome,
            UserManagementMutationOutcome, UserManagementPageData, UserManagementQuery,
            UserProfilePatch, UserRepository, UserRepositoryError, UserStateTransaction,
        },
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr,
    EntityTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};

use super::{
    codec::{
        to_domain, update_preferred_mfa_method, update_theme_preference, user_attribute_changes,
    },
    support::storage,
};
use crate::{
    database::{
        audit,
        entity::user::{self, Column as UserColumn, Entity as UserEntity},
        repository::{
            authorization_lifecycle::{renew_user_version_in_txn, sync_user_authority_in_txn},
            email_verification::discard_for_user_in_txn,
            user_invitation::discard_invitation_in_txn,
        },
        timestamp::{DbTimestamp, ToDb},
    },
    email::EmailQueue,
};

pub struct PgUserRepository {
    pub(super) db: DatabaseConnection,
    email_queue: Option<EmailQueue>,
}

macro_rules! apply_patch {
    ($active:ident, $patch:ident, $($field:ident),+ $(,)?) => {
        $(
            if let Some(value) = $patch.$field.take() {
                $active.$field = Set(value);
            }
        )+
    };
}

impl PgUserRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            email_queue: None,
        }
    }

    /// Let invitations queue their email.
    #[must_use]
    pub fn with_email_queue(mut self, email_queue: EmailQueue) -> Self {
        self.email_queue = Some(email_queue);
        self
    }

    pub(super) fn email_queue(&self) -> Result<&EmailQueue, UserRepositoryError> {
        self.email_queue.as_ref().ok_or_else(|| {
            storage(DbErr::Custom(
                "user repository has no email queue".to_owned(),
            ))
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "identifier_exists"))]
    async fn identifier_exists(
        connection: &impl ConnectionTrait,
        column: user::Column,
        normalized: &str,
        except_id: i64,
    ) -> Result<bool, UserRepositoryError> {
        UserEntity::find()
            .filter(column.eq(normalized))
            .filter(UserColumn::Id.ne(except_id))
            .one(connection)
            .await
            .map(|user| user.is_some())
            .map_err(storage)
    }
}

#[async_trait]
impl UserRepository for PgUserRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_identifier"))]
    async fn find_by_identifier(&self, identifier: &str) -> Result<User, UserRepositoryError> {
        let normalized =
            normalize_identifier(identifier).ok_or(UserRepositoryError::UserNotFound)?;
        let model = UserEntity::find()
            .filter(
                Condition::any()
                    .add(UserColumn::EmailNormalized.eq(&normalized))
                    .add(UserColumn::NameNormalized.eq(&normalized)),
            )
            .one(&self.db)
            .await
            .map_err(storage)?;
        model
            .map(to_domain)
            .transpose()?
            .ok_or(UserRepositoryError::UserNotFound)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "find_by_oid"))]
    async fn find_by_oid(&self, oid: UserOid) -> Result<Option<User>, UserRepositoryError> {
        let model = UserEntity::find()
            .filter(UserColumn::Oid.eq(oid.as_uuid()))
            .one(&self.db)
            .await
            .map_err(storage)?;
        model.map(to_domain).transpose()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "increment_failed_attempts"))]
    async fn increment_failed_attempts(
        &self,
        user_oid: UserOid,
        lock_threshold: i32,
        lock_until: Timestamp,
    ) -> Result<i32, UserRepositoryError> {
        let oid = user_oid.as_uuid();
        let now_utc = Timestamp::now();
        let now = now_utc.to_db();
        let transaction = self
            .db
            .begin()
            .await
            .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?;
        let updated = UserEntity::update_many()
            .col_expr(
                UserColumn::FailedAttempts,
                Expr::col(UserColumn::FailedAttempts).add(1),
            )
            .col_expr(UserColumn::UpdatedAt, Expr::value(Some(now)))
            .filter(UserColumn::Oid.eq(oid))
            .exec_with_returning(&transaction)
            .await
            .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?
            .into_iter()
            .next()
            .ok_or(UserRepositoryError::UserNotFound)?;
        let attempts = updated.failed_attempts;
        let was_permanently_locked = updated.locked && updated.locked_until.is_none();
        let was_effectively_locked = updated.locked
            && updated
                .locked_until
                .is_none_or(|until| until.instant() > now_utc);

        if attempts >= lock_threshold && !was_permanently_locked {
            UserEntity::update_many()
                .col_expr(UserColumn::Locked, Expr::value(true))
                .col_expr(
                    UserColumn::LockedUntil,
                    Expr::value(Some(lock_until.to_db())),
                )
                .col_expr(UserColumn::UpdatedAt, Expr::value(Some(now)))
                .filter(UserColumn::Oid.eq(oid))
                .exec(&transaction)
                .await
                .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?;
        }
        // Temporary brute-force lockouts must never permanently tombstone
        // already-issued OAuth/OIDC credentials; only rotate the user CAS
        // token here.
        renew_user_version_in_txn(&transaction, updated.id)
            .await
            .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?;
        if !was_effectively_locked && attempts >= lock_threshold {
            audit::record(
                &transaction,
                AuditRecord::success(AuditAction::AccountLock, oid).actor(AuditActor::system()),
            )
            .await
            .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?;
        }
        transaction
            .commit()
            .await
            .map_err(|error| UserRepositoryError::UpdateFailedAttempts(Box::new(error)))?;
        Ok(attempts)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "reset_failed_attempts"))]
    async fn reset_failed_attempts(&self, user_oid: UserOid) -> Result<(), UserRepositoryError> {
        let oid = user_oid.as_uuid();
        let now = Timestamp::now().to_db();
        let transaction = self
            .db
            .begin()
            .await
            .map_err(|error| UserRepositoryError::ResetFailedAttempts(Box::new(error)))?;
        let current = UserEntity::find()
            .select_only()
            .columns([UserColumn::Id, UserColumn::Locked, UserColumn::LockedUntil])
            .filter(UserColumn::Oid.eq(oid))
            .lock_exclusive()
            .into_tuple::<(i64, bool, Option<DbTimestamp>)>()
            .one(&transaction)
            .await
            .map_err(|error| UserRepositoryError::ResetFailedAttempts(Box::new(error)))?;
        let Some((user_id, was_locked, was_locked_until)) = current else {
            transaction
                .commit()
                .await
                .map_err(|error| UserRepositoryError::ResetFailedAttempts(Box::new(error)))?;
            return Ok(());
        };
        UserEntity::update_many()
            .col_expr(UserColumn::FailedAttempts, Expr::value(0i32))
            .col_expr(UserColumn::Locked, Expr::value(false))
            .col_expr(
                UserColumn::LockedUntil,
                Expr::value(Option::<DbTimestamp>::None),
            )
            .col_expr(UserColumn::UpdatedAt, Expr::value(Some(now)))
            .filter(UserColumn::Oid.eq(oid))
            .exec(&transaction)
            .await
            .map_err(|e| UserRepositoryError::ResetFailedAttempts(Box::new(e)))?;
        if was_locked && was_locked_until.is_none() {
            sync_user_authority_in_txn(&transaction, user_id)
                .await
                .map_err(|error| UserRepositoryError::ResetFailedAttempts(Box::new(error)))?;
        } else {
            renew_user_version_in_txn(&transaction, user_id)
                .await
                .map_err(|error| UserRepositoryError::ResetFailedAttempts(Box::new(error)))?;
        }
        transaction
            .commit()
            .await
            .map_err(|e| UserRepositoryError::ResetFailedAttempts(Box::new(e)))?;
        Ok(())
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_identifier"))]
    async fn update_identifier(
        &self,
        oid: UserOid,
        update: UserIdentifierUpdate,
    ) -> Result<Option<User>, UserRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let Some(model) = UserEntity::find()
            .filter(UserColumn::Oid.eq(oid.as_uuid()))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
        else {
            return Ok(None);
        };

        let before = model.clone();
        let mut active: user::ActiveModel = model.clone().into();
        match &update {
            UserIdentifierUpdate::Username { value, normalized } => {
                if normalized != &model.name_normalized
                    && Self::identifier_exists(
                        &txn,
                        UserColumn::NameNormalized,
                        normalized,
                        model.id,
                    )
                    .await?
                {
                    return Err(UserRepositoryError::UsernameExists);
                }
                active.name = Set(value.clone());
                active.name_normalized = Set(normalized.clone());
            }
            UserIdentifierUpdate::Email { value, normalized } => {
                if normalized != &model.email_normalized
                    && Self::identifier_exists(
                        &txn,
                        UserColumn::EmailNormalized,
                        normalized,
                        model.id,
                    )
                    .await?
                {
                    return Err(UserRepositoryError::EmailExists);
                }
                let changed = normalized != &model.email_normalized;
                active.email = Set(value.clone());
                active.email_normalized = Set(normalized.clone());
                if changed {
                    active.email_verified = Set(false);
                }
            }
        }
        active.updated_at = Set(Some(Timestamp::now().into()));
        let email_changed = matches!(
            &update,
            UserIdentifierUpdate::Email { normalized, .. } if normalized != &model.email_normalized
        );
        match active.update(&txn).await {
            Ok(mut model) => {
                if email_changed {
                    discard_for_user_in_txn(&txn, model.id)
                        .await
                        .map_err(storage)?;
                    discard_invitation_in_txn(&txn, model.id)
                        .await
                        .map_err(storage)?;
                }
                model.version = renew_user_version_in_txn(&txn, model.id)
                    .await
                    .map_err(storage)?
                    .as_uuid();
                audit::record(
                    &txn,
                    AuditRecord::success(AuditAction::AccountIdentifierUpdate, oid.as_uuid())
                        .with_changes(|changes| {
                            user_attribute_changes(changes, &before, &model);
                        }),
                )
                .await
                .map_err(storage)?;
                let user = to_domain(model)?;
                txn.commit().await.map_err(storage)?;
                Ok(Some(user))
            }
            Err(error) => {
                txn.rollback().await.map_err(storage)?;
                match &update {
                    UserIdentifierUpdate::Username { normalized, .. }
                        if Self::identifier_exists(
                            &self.db,
                            UserColumn::NameNormalized,
                            normalized,
                            model.id,
                        )
                        .await? =>
                    {
                        return Err(UserRepositoryError::UsernameExists);
                    }
                    UserIdentifierUpdate::Email { normalized, .. }
                        if Self::identifier_exists(
                            &self.db,
                            UserColumn::EmailNormalized,
                            normalized,
                            model.id,
                        )
                        .await? =>
                    {
                        return Err(UserRepositoryError::EmailExists);
                    }
                    _ => {}
                }
                Err(storage(error))
            }
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "update_profile"))]
    async fn update_profile(
        &self,
        oid: UserOid,
        mut patch: UserProfilePatch,
    ) -> Result<Option<User>, UserRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let Some(model) = UserEntity::find()
            .filter(UserColumn::Oid.eq(oid.as_uuid()))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
        else {
            return Ok(None);
        };
        let before = model.clone();
        let mut preferences = model.preferences.clone();
        let mut active: user::ActiveModel = model.into();
        apply_patch!(
            active,
            patch,
            given_name,
            family_name,
            middle_name,
            nickname
        );
        apply_patch!(active, patch, profile, picture, website, gender);
        apply_patch!(active, patch, birthdate, zone_info, locale);
        let preferences_changed = patch.theme.is_some() || patch.preferred_mfa_method.is_some();
        if let Some(theme) = patch.theme.take() {
            update_theme_preference(&mut preferences, theme);
        }
        if let Some(method) = patch.preferred_mfa_method {
            update_preferred_mfa_method(&mut preferences, method);
        }
        if preferences_changed {
            active.preferences = Set(preferences);
        }
        apply_patch!(
            active,
            patch,
            address_formatted,
            address_street_address,
            address_locality,
            address_region,
            address_postal_code,
            address_country
        );
        active.updated_at = Set(Some(Timestamp::now().into()));
        let mut model = active.update(&txn).await.map_err(storage)?;
        model.version = renew_user_version_in_txn(&txn, model.id)
            .await
            .map_err(storage)?
            .as_uuid();
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountProfileUpdate, oid.as_uuid())
                .with_changes(|changes| user_attribute_changes(changes, &before, &model)),
        )
        .await
        .map_err(storage)?;
        let user = to_domain(model)?;
        txn.commit().await.map_err(storage)?;
        Ok(Some(user))
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.count"))]
    async fn count_users(&self, filter: UserFilter) -> Result<u64, UserRepositoryError> {
        self.count_users_impl(filter).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.list"))]
    async fn list_users(
        &self,
        query: UserManagementQuery,
    ) -> Result<UserManagementPageData, UserRepositoryError> {
        self.list_users_impl(query).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.find_many"))]
    async fn find_users(&self, user_oids: Vec<UserOid>) -> Result<Vec<User>, UserRepositoryError> {
        self.find_users_impl(user_oids).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.create"))]
    async fn create_user(
        &self,
        command: CreateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.create_user_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.update"))]
    async fn update_user(
        &self,
        command: UpdateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.update_user_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.state"))]
    async fn set_user_enabled(
        &self,
        command: UserStateTransaction,
        enabled: bool,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.set_user_enabled_impl(command, enabled).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.unlock"))]
    async fn unlock_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.unlock_user_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.reset_password"))]
    async fn reset_user_password(
        &self,
        command: UserStateTransaction,
        password: Password,
        keep_history: u32,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.reset_user_password_impl(command, password, keep_history)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.reset_mfa"))]
    async fn reset_user_mfa(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.reset_user_mfa_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.revoke_sessions"))]
    async fn revoke_user_sessions(
        &self,
        command: RevokeUserSessionsTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.revoke_user_sessions_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.send_invitation"))]
    async fn send_user_invitation(
        &self,
        command: SendUserInvitationTransaction,
    ) -> Result<UserInvitationOutcome, UserRepositoryError> {
        self.send_user_invitation_impl(command).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.delete"))]
    async fn delete_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        self.delete_user_impl(command).await
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::user::{MfaMethod, UserTheme, repository::UserRepositoryError};
    use jiff::Timestamp;
    use serde_json::json;
    use uuid::Uuid;

    use super::super::codec::{to_domain, update_theme_preference};
    use crate::database::entity::user;

    #[test]
    fn maps_oidc_phone_and_address_claim_fields() {
        let model = user_model();

        let user = to_domain(model).unwrap();

        assert_eq!(user.phone_number.as_deref(), Some("+12025550123"));
        assert_eq!(user.phone_number_verified, Some(true));
        assert_eq!(
            user.address_formatted.as_deref(),
            Some("1 Main St\nExample City")
        );
        assert_eq!(user.address_street_address.as_deref(), Some("1 Main St"));
        assert_eq!(user.address_locality.as_deref(), Some("Example City"));
        assert_eq!(user.address_region.as_deref(), Some("CA"));
        assert_eq!(user.address_postal_code.as_deref(), Some("94000"));
        assert_eq!(user.address_country.as_deref(), Some("US"));
        assert_eq!(user.theme.map(UserTheme::as_str), Some("dark"));
    }

    #[test]
    fn mfa_preference_defaults_and_rejects_corrupt_values() {
        let mut model = user_model();
        assert_eq!(
            to_domain(model.clone()).unwrap().preferred_mfa_method,
            MfaMethod::Passkey
        );
        model.preferences["preferred_mfa_method"] = json!("otp");
        assert_eq!(
            to_domain(model.clone()).unwrap().preferred_mfa_method,
            MfaMethod::Otp
        );
        model.preferences["preferred_mfa_method"] = json!("unsupported");
        assert!(matches!(
            to_domain(model),
            Err(UserRepositoryError::InvalidStoredMfaPreference)
        ));
    }

    #[test]
    fn updating_theme_preserves_other_json_preferences() {
        let mut preferences = json!({
            "theme": "light",
            "compact_navigation": true,
            "preferred_mfa_method": "otp",
        });

        update_theme_preference(&mut preferences, Some(UserTheme::Dark));

        assert_eq!(preferences["theme"], "dark");
        assert_eq!(preferences["compact_navigation"], true);
        assert_eq!(preferences["preferred_mfa_method"], "otp");

        update_theme_preference(&mut preferences, None);

        assert!(preferences.get("theme").is_none());
        assert_eq!(preferences["compact_navigation"], true);
    }

    fn user_model() -> user::Model {
        let now = Timestamp::now().into();
        user::Model {
            id: 1,
            oid: Uuid::nil(),
            version: Uuid::new_v4(),
            email: "user@example.com".to_string(),
            email_normalized: "user@example.com".to_string(),
            name: "User".to_string(),
            name_normalized: "user".to_string(),
            given_name: None,
            family_name: None,
            middle_name: None,
            nickname: None,
            profile: None,
            picture: None,
            website: None,
            gender: None,
            birthdate: None,
            zone_info: None,
            locale: None,
            preferences: json!({ "theme": "dark" }),
            email_verified: true,
            phone_number: Some("+12025550123".to_string()),
            phone_number_verified: Some(true),
            address_formatted: Some("1 Main St\nExample City".to_string()),
            address_street_address: Some("1 Main St".to_string()),
            address_locality: Some("Example City".to_string()),
            address_region: Some("CA".to_string()),
            address_postal_code: Some("94000".to_string()),
            address_country: Some("US".to_string()),
            failed_attempts: 0,
            enabled: true,
            locked: false,
            locked_until: None,
            required_actions: serde_json::json!([]),
            created_at: now,
            updated_at: None,
        }
    }
}
