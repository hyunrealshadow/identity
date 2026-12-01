//! Transactional persistence for P2 instance user management.
//!
//! Every write re-locks the issuing client and reloads the actor's
//! authoritative binding/grant with a row lock and the target's owner state
//! inside the same transaction. The write also rotates the core `user.version`
//! UUID, writes the semantic audit fact and commits all of it together.

use crate::database::timestamp::DbTimestamp;
use async_trait::async_trait;
use identity_application::{
    authorization::ManagementAuthority,
    user::{
        Password,
        invitation::{USER_INVITATION_DELIVERY, UserInvitationStatus},
        management::{
            CreateUserTransaction, SendUserInvitationTransaction, UpdateUserTransaction,
            UserFilter, UserInvitationOutcome, UserManagementMutationOutcome,
            UserManagementPageData, UserManagementQuery, UserManagementRepository,
            UserManagementRepositoryError, UserOrder as ManagementUserOrder, UserStateTransaction,
            repository::RevokeUserSessionsTransaction,
        },
    },
};
use identity_domain::{
    audit::{AuditAction, AuditField, AuditRecord},
    auth::SessionStatus,
    authorization::ManagementScope,
    pagination::{PageItem, SortKey},
    user::{RequiredAction, User, UserOid, repository::UserRepositoryError},
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection,
    DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set,
    TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use serde_json::{json, to_value};
use uuid::Uuid;

use super::{
    authorization_graph::user_version,
    authorization_lifecycle::{
        RecoverableAdminError, ensure_recoverable_authorization_administrator,
        renew_user_version_in_txn, sync_user_authority_in_txn,
    },
    email_verification::discard_for_user_in_txn,
    keyset::{KeysetOrder, KeysetRows, KeysetSelect},
    management_authority::{
        append_semantic_audit, lock_management_write, recheck_actor_authority, recheck_authority,
    },
    session_security::lock_account_sessions,
    shared::lock_user_credentials,
    user::{
        required_actions_value, stored_required_actions, to_domain, update_theme_preference,
        user_attribute_changes,
    },
    user_credential::prune_password_history,
    user_invitation::{
        InvitationIssueOutcome, discard_invitation_in_txn, has_password, issue_in_txn,
        live_passwords,
    },
};
use crate::{
    database::{
        client_authorization_boundary::withdraw_artifacts,
        entity::{
            authentication_challenge, client_authorization, group_membership, group_role, login,
            session, user,
            user::{Column as UserColumn, Entity as UserEntity},
            user_credential, user_role,
        },
        query::json_text,
    },
    email::EmailQueue,
};

pub struct UserManagementRepositoryImpl {
    db: DatabaseConnection,
    email_queue: Option<EmailQueue>,
}

impl UserManagementRepositoryImpl {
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

    fn email_queue(&self) -> Result<&EmailQueue, UserManagementRepositoryError> {
        self.email_queue.as_ref().ok_or_else(|| {
            storage(DbErr::Custom(
                "user management repository has no email queue".to_owned(),
            ))
        })
    }
}

impl UserManagementRepositoryImpl {
    /// Open a user write: lifecycle, client, credential and user locks in the
    /// documented order, then live authority for the target. `None` when the
    /// user does not exist.
    async fn lock_user_write(
        &self,
        authority: &ManagementAuthority,
        user_oid: UserOid,
    ) -> Result<Option<(DatabaseTransaction, user::Model)>, UserManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        lock_management_write(&txn, authority).await?;
        // Issuance takes the credential lock before the user row lock.
        lock_user_credentials(&txn, user_oid)
            .await
            .map_err(storage)?;
        let Some(model) = UserEntity::find()
            .filter(UserColumn::Oid.eq(Uuid::from(user_oid)))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
        else {
            return Ok(None);
        };
        recheck_actor_authority(&txn, authority, ManagementScope::UsersWrite, Some(user_oid))
            .await?;
        Ok(Some((txn, model)))
    }

    /// [`Self::lock_user_write`] for the expected version. A business outcome
    /// ends the write before any change.
    async fn begin_user_write(
        &self,
        authority: &ManagementAuthority,
        user_oid: UserOid,
        expected_version: Uuid,
    ) -> Result<
        Result<(DatabaseTransaction, user::Model), UserManagementMutationOutcome>,
        UserManagementRepositoryError,
    > {
        let Some((txn, model)) = self.lock_user_write(authority, user_oid).await? else {
            return Ok(Err(UserManagementMutationOutcome::UserNotFound));
        };
        if model.version != expected_version {
            return Ok(Err(UserManagementMutationOutcome::VersionConflict {
                current_version: model.version,
            }));
        }
        Ok(Ok((txn, model)))
    }
}

async fn finish_user_write(
    txn: DatabaseTransaction,
    updated: user::Model,
) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
    let user = to_domain(updated).map_err(map_domain_user)?;
    txn.commit().await.map_err(storage)?;
    Ok(UserManagementMutationOutcome::Success(Box::new(user)))
}

#[async_trait]
impl UserManagementRepository for UserManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.count"))]
    async fn count_users(&self, filter: UserFilter) -> Result<u64, UserManagementRepositoryError> {
        use sea_orm::PaginatorTrait;
        filtered_users(&filter)
            .count(&self.db)
            .await
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.list"))]
    async fn list_users(
        &self,
        query: UserManagementQuery,
    ) -> Result<UserManagementPageData, UserManagementRepositoryError> {
        let column = match query.order {
            ManagementUserOrder::CreatedAtAsc | ManagementUserOrder::CreatedAtDesc => {
                UserColumn::CreatedAt
            }
            ManagementUserOrder::UsernameAsc | ManagementUserOrder::UsernameDesc => {
                UserColumn::NameNormalized
            }
        };
        let order = KeysetOrder::new(
            (UserEntity, column),
            (UserEntity, UserColumn::Id),
            query.order.is_descending(),
        );
        let models = filtered_users(&query.filter)
            .keyset(&order, &query.window)
            .map_err(storage)?
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, models).into_page(|model| {
            let cursor = match query.order {
                ManagementUserOrder::CreatedAtAsc | ManagementUserOrder::CreatedAtDesc => {
                    SortKey::created_at_id(model.created_at.instant(), model.id)
                }
                ManagementUserOrder::UsernameAsc | ManagementUserOrder::UsernameDesc => {
                    SortKey::text_id(model.name_normalized.clone(), model.id)
                }
            };
            let item = to_domain(model).map_err(map_domain_user)?;
            Ok(PageItem { cursor, item })
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.find"))]
    async fn find_user(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<User>, UserManagementRepositoryError> {
        let model = UserEntity::find()
            .filter(UserColumn::Oid.eq(Uuid::from(user_oid)))
            .one(&self.db)
            .await
            .map_err(storage)?;
        match model {
            Some(model) => to_domain(model).map(Some).map_err(map_domain_user),
            None => Ok(None),
        }
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.find_many"))]
    async fn find_users(
        &self,
        user_oids: Vec<UserOid>,
    ) -> Result<Vec<User>, UserManagementRepositoryError> {
        if user_oids.is_empty() {
            return Ok(Vec::new());
        }
        UserEntity::find()
            .filter(UserColumn::Oid.is_in(user_oids.into_iter().map(Uuid::from)))
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|model| to_domain(model).map_err(map_domain_user))
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.create"))]
    async fn create_user(
        &self,
        command: CreateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::UsersWrite, None).await?;
        if identifier_exists(
            &txn,
            UserColumn::NameNormalized,
            &command.username_normalized,
            None,
        )
        .await?
        {
            return Ok(UserManagementMutationOutcome::UsernameExists);
        }
        if identifier_exists(
            &txn,
            UserColumn::EmailNormalized,
            &command.email_normalized,
            None,
        )
        .await?
        {
            return Ok(UserManagementMutationOutcome::EmailExists);
        }

        let now = Timestamp::now();
        let user_oid = Uuid::new_v4();
        let mut preferences = json!({});
        if let Some(theme) = command.profile.theme {
            update_theme_preference(&mut preferences, theme);
        }
        let mut active = user::ActiveModel {
            oid: Set(user_oid),
            name: Set(command.username.clone()),
            name_normalized: Set(command.username_normalized.clone()),
            email: Set(command.email.clone()),
            email_normalized: Set(command.email_normalized.clone()),
            email_verified: Set(false),
            preferences: Set(preferences),
            failed_attempts: Set(0),
            enabled: Set(true),
            locked: Set(false),
            created_at: Set(now.into()),
            ..Default::default()
        };
        apply_profile(&mut active, &command.profile);
        let inserted = active.insert(&txn).await;
        let model = match inserted {
            Ok(model) => model,
            Err(error) => {
                let _ = txn.rollback().await;
                if identifier_exists(
                    &self.db,
                    UserColumn::NameNormalized,
                    &command.username_normalized,
                    None,
                )
                .await?
                {
                    return Ok(UserManagementMutationOutcome::UsernameExists);
                }
                if identifier_exists(
                    &self.db,
                    UserColumn::EmailNormalized,
                    &command.email_normalized,
                    None,
                )
                .await?
                {
                    return Ok(UserManagementMutationOutcome::EmailExists);
                }
                return Err(storage(error));
            }
        };

        if let Some(password) = &command.password {
            let data = to_value(password).map_err(storage_any)?;
            insert_password(&txn, model.id, data).await?;
        }

        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserCreate, user_oid),
        )
        .await?;
        if let Some(invitation) = &command.invitation {
            // A new account has no earlier invitation to wait for, and the
            // email was written for the address it is created with.
            match issue_in_txn(
                &txn,
                self.email_queue()?,
                model.id,
                &model.email_normalized,
                invitation,
                USER_INVITATION_DELIVERY,
            )
            .await
            .map_err(storage)?
            {
                InvitationIssueOutcome::Issued => {}
                InvitationIssueOutcome::TooSoon(_) | InvitationIssueOutcome::AddressChanged => {
                    return Err(storage(DbErr::Custom(
                        "a new account's invitation was not issued".to_owned(),
                    )));
                }
            }
            append_semantic_audit(
                &txn,
                &command.authority,
                AuditRecord::success(AuditAction::UserInvite, user_oid),
            )
            .await?;
        }
        finish_user_write(txn, model).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.update"))]
    async fn update_user(
        &self,
        command: UpdateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };
        if let Some(username) = &command.username
            && identifier_exists(
                &txn,
                UserColumn::NameNormalized,
                &username.normalized,
                Some(model.id),
            )
            .await?
        {
            return Ok(UserManagementMutationOutcome::UsernameExists);
        }
        if let Some(email) = &command.email
            && identifier_exists(
                &txn,
                UserColumn::EmailNormalized,
                &email.normalized,
                Some(model.id),
            )
            .await?
        {
            return Ok(UserManagementMutationOutcome::EmailExists);
        }

        let mut active: user::ActiveModel = model.clone().into();
        if let Some(username) = &command.username {
            active.name = Set(username.value.clone());
            active.name_normalized = Set(username.normalized.clone());
        }
        if let Some(email) = &command.email {
            let changed = email.normalized != model.email_normalized;
            active.email = Set(email.value.clone());
            active.email_normalized = Set(email.normalized.clone());
            if changed {
                active.email_verified = Set(false);
            }
        }
        if let Some(verified) = command.email_verified {
            active.email_verified = Set(verified);
        }
        if let Some(actions) = &command.required_actions {
            active.required_actions = Set(required_actions_value(actions));
        }
        if let Some(theme) = command.profile.theme {
            let mut preferences = model.preferences.clone();
            update_theme_preference(&mut preferences, theme);
            active.preferences = Set(preferences);
        }
        apply_profile(&mut active, &command.profile);
        active.updated_at = Set(Some(Timestamp::now().into()));

        let updated = match active.update(&txn).await {
            Ok(updated) => updated,
            Err(error) => {
                let _ = txn.rollback().await;
                if let Some(username) = &command.username
                    && identifier_exists(
                        &self.db,
                        UserColumn::NameNormalized,
                        &username.normalized,
                        Some(model.id),
                    )
                    .await?
                {
                    return Ok(UserManagementMutationOutcome::UsernameExists);
                }
                if let Some(email) = &command.email
                    && identifier_exists(
                        &self.db,
                        UserColumn::EmailNormalized,
                        &email.normalized,
                        Some(model.id),
                    )
                    .await?
                {
                    return Ok(UserManagementMutationOutcome::EmailExists);
                }
                return Err(storage(error));
            }
        };
        let version = renew_user_version_in_txn(&txn, updated.id)
            .await
            .map_err(storage)?;
        // A changed address voids any verification of the previous one and any
        // outstanding invitation; an address marked verified needs none.
        if updated.email_normalized != model.email_normalized
            || (updated.email_verified && !model.email_verified)
        {
            discard_for_user_in_txn(&txn, updated.id)
                .await
                .map_err(storage)?;
        }
        if updated.email_normalized != model.email_normalized {
            discard_invitation_in_txn(&txn, updated.id)
                .await
                .map_err(storage)?;
        }
        let mut updated = updated;
        updated.version = version.as_uuid();
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserUpdate, Uuid::from(command.user_oid))
                .with_changes(|changes| user_attribute_changes(changes, &model, &updated)),
        )
        .await?;
        finish_user_write(txn, updated).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.state"))]
    async fn set_user_enabled(
        &self,
        command: UserStateTransaction,
        enabled: bool,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };

        let action =
            AuditAction::toggle(enabled, AuditAction::UserEnable, AuditAction::UserDisable);
        if model.enabled == enabled {
            // An explicit request that changes nothing still passed authority
            // re-verification and the expected-version CAS above. Preserve the
            // semantic audit fact but leave the user UUID and every issued
            // artifact untouched: there was no authority transition.
            append_semantic_audit(
                &txn,
                &command.authority,
                AuditRecord::success(action, Uuid::from(command.user_oid)),
            )
            .await?;
            return finish_user_write(txn, model).await;
        }

        let mut active: user::ActiveModel = model.clone().into();
        active.enabled = Set(enabled);
        active.updated_at = Set(Some(Timestamp::now().into()));
        let mut updated = active.update(&txn).await.map_err(storage)?;
        if enabled {
            updated.version = sync_user_authority_in_txn(&txn, updated.id)
                .await
                .map_err(storage)?
                .as_uuid();
        } else {
            invalidate_access_in_txn(&txn, command.user_oid, updated.id).await?;
            // Capability-based last recoverable authorization administrator:
            // the proposed disablement is already visible in this transaction.
            if !keeps_recoverable_administrator(&txn).await? {
                return Ok(UserManagementMutationOutcome::LastOwnerProtected);
            }
            updated.version = user_version(&txn, updated.id).await.map_err(storage)?;
        }
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(action, Uuid::from(command.user_oid)),
        )
        .await?;
        finish_user_write(txn, updated).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.unlock"))]
    async fn unlock_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };

        if !model.locked && model.locked_until.is_none() && model.failed_attempts == 0 {
            // Already fully unlocked. Authority re-verification and the
            // expected-version CAS still ran, but there is no transition to
            // record beyond the explicit request's semantic audit fact. Do not
            // rotate the UUID or withdraw existing artifacts.
            append_semantic_audit(
                &txn,
                &command.authority,
                AuditRecord::success(AuditAction::UserUnlock, Uuid::from(command.user_oid)),
            )
            .await?;
            return finish_user_write(txn, model).await;
        }

        let was_permanently_locked = model.locked && model.locked_until.is_none();
        let mut active: user::ActiveModel = model.clone().into();
        active.locked = Set(false);
        active.locked_until = Set(Option::<DbTimestamp>::None);
        active.failed_attempts = Set(0);
        active.updated_at = Set(Some(Timestamp::now().into()));
        let mut updated = active.update(&txn).await.map_err(storage)?;
        updated.version = if was_permanently_locked {
            sync_user_authority_in_txn(&txn, updated.id)
                .await
                .map_err(storage)?
                .as_uuid()
        } else {
            renew_user_version_in_txn(&txn, updated.id)
                .await
                .map_err(storage)?
                .as_uuid()
        };
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserUnlock, Uuid::from(command.user_oid)),
        )
        .await?;
        finish_user_write(txn, updated).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.reset_password"))]
    async fn reset_user_password(
        &self,
        command: UserStateTransaction,
        password: Password,
        keep_history: u32,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };
        let mut data = to_value(&password).map_err(storage_any)?;
        if let Some(object) = data.as_object_mut() {
            object.insert("temporary".to_owned(), json!(true));
        }
        let current = live_passwords(model.id)
            .order_by_desc(user_credential::Column::Id)
            .one(&txn)
            .await
            .map_err(storage)?;
        match current {
            Some(current) => {
                if keep_history > 0 && current.data.get("temporary") != Some(&json!(true)) {
                    user_credential::ActiveModel {
                        oid: Set(Uuid::new_v4()),
                        user_id: Set(current.user_id),
                        r#type: Set(current.r#type.clone()),
                        data: Set(current.data.clone()),
                        expires_at: Set(Some(Timestamp::now().into())),
                        created_at: Set(current.created_at),
                        updated_at: Set(current.updated_at),
                        ..Default::default()
                    }
                    .insert(&txn)
                    .await
                    .map_err(storage)?;
                }
                // A new credential OID marks a semantic replacement.
                let mut active: user_credential::ActiveModel = current.into();
                active.oid = Set(Uuid::new_v4());
                active.data = Set(data);
                active.updated_at = Set(Some(Timestamp::now().into()));
                active.update(&txn).await.map_err(storage)?;
            }
            None => {
                insert_password(&txn, model.id, data).await?;
            }
        }
        prune_password_history(&txn, model.id, keep_history)
            .await
            .map_err(storage)?;
        // A password replaces any outstanding invitation to set one.
        discard_invitation_in_txn(&txn, model.id)
            .await
            .map_err(storage)?;
        let mut required_actions =
            stored_required_actions(&model.required_actions).map_err(map_domain_user)?;
        let newly_required = required_actions.insert(RequiredAction::ChangePassword);
        let mut active: user::ActiveModel = model.clone().into();
        active.required_actions = Set(required_actions_value(&required_actions));
        active.failed_attempts = Set(0);
        if model.locked_until.is_some() {
            active.locked = Set(false);
            active.locked_until = Set(None);
        }
        active.updated_at = Set(Some(Timestamp::now().into()));
        let mut updated = active.update(&txn).await.map_err(storage)?;
        invalidate_access_in_txn(&txn, command.user_oid, updated.id).await?;
        updated.version = user_version(&txn, updated.id).await.map_err(storage)?;
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserPasswordReset, Uuid::from(command.user_oid))
                .with_changes(|changes| {
                    changes.secret(AuditField::Password);
                    if newly_required {
                        changes.delta(
                            AuditField::RequiredActions,
                            &[RequiredAction::ChangePassword],
                            &[] as &[RequiredAction],
                        );
                    }
                }),
        )
        .await?;
        finish_user_write(txn, updated).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.reset_mfa"))]
    async fn reset_user_mfa(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };
        if !has_password(&txn, model.id).await.map_err(storage)? {
            return Ok(UserManagementMutationOutcome::NoPassword);
        }
        let removed = user_credential::Entity::delete_many()
            .filter(user_credential::Column::UserId.eq(model.id))
            .filter(user_credential::Column::Type.is_in(["otp", "recovery_code", "passkey"]))
            .exec_with_returning(&txn)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|credential| credential.r#type)
            .collect::<Vec<_>>();
        invalidate_access_in_txn(&txn, command.user_oid, model.id).await?;
        if !keeps_recoverable_administrator(&txn).await? {
            return Ok(UserManagementMutationOutcome::LastOwnerProtected);
        }
        let mut updated = model.clone();
        updated.version = user_version(&txn, updated.id).await.map_err(storage)?;
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserMfaReset, Uuid::from(command.user_oid))
                .with_changes(|changes| {
                    for (kind, field) in [
                        ("otp", AuditField::Totp),
                        ("recovery_code", AuditField::RecoveryCodes),
                        ("passkey", AuditField::Passkey),
                    ] {
                        if removed.iter().any(|removed| removed == kind) {
                            changes.secret(field);
                        }
                    }
                }),
        )
        .await?;
        finish_user_write(txn, updated).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.revoke_sessions"))]
    async fn revoke_user_sessions(
        &self,
        command: RevokeUserSessionsTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let Some((txn, model)) = self
            .lock_user_write(&command.authority, command.user_oid)
            .await?
        else {
            return Ok(UserManagementMutationOutcome::UserNotFound);
        };
        lock_account_sessions(&txn, model.id)
            .await
            .map_err(storage)?;
        let mut active = session::Entity::find()
            .filter(session::Column::UserId.eq(model.id))
            .filter(session::Column::Status.eq(SessionStatus::ACTIVE.as_str()))
            .filter(session::Column::RevokedAt.is_null());
        if let Some(sessions) = &command.sessions {
            active = active.filter(session::Column::Oid.is_in(sessions.iter().copied()));
        }
        let targets = active.all(&txn).await.map_err(storage)?;
        if command
            .sessions
            .as_ref()
            .is_some_and(|sessions| sessions.len() != targets.len())
        {
            return Ok(UserManagementMutationOutcome::SessionNotFound);
        }
        if !targets.is_empty() {
            let ids = || targets.iter().map(|session| session.id);
            revoke_sessions(&txn, session::Column::Id.is_in(ids())).await?;
            authentication_challenge::Entity::delete_many()
                .filter(authentication_challenge::Column::SessionId.is_in(ids()))
                .exec(&txn)
                .await
                .map_err(storage)?;
            let session_oids = targets.iter().map(|session| session.oid.to_string());
            withdraw_artifacts(
                &txn,
                Condition::all()
                    .add(client_authorization::Column::Type.is_in([
                        "authorization_code",
                        "access_token",
                        "refresh_token",
                    ]))
                    .add(authorization_data("session_oid").is_in(session_oids)),
            )
            .await
            .map_err(storage)?;
        }
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserSessionRevoke, Uuid::from(command.user_oid))
                .label(model.name.clone()),
        )
        .await?;
        finish_user_write(txn, model).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.send_invitation"))]
    async fn send_user_invitation(
        &self,
        command: SendUserInvitationTransaction,
    ) -> Result<UserInvitationOutcome, UserManagementRepositoryError> {
        let Some((txn, model)) = self
            .lock_user_write(&command.authority, command.user_oid)
            .await?
        else {
            return Ok(UserInvitationOutcome::UserNotFound);
        };
        if !model.enabled {
            return Ok(UserInvitationOutcome::UserDisabled);
        }
        if has_password(&txn, model.id).await.map_err(storage)? {
            return Ok(UserInvitationOutcome::HasPassword);
        }
        match issue_in_txn(
            &txn,
            self.email_queue()?,
            model.id,
            &model.email_normalized,
            &command.invitation,
            command.delivery,
        )
        .await
        .map_err(storage)?
        {
            InvitationIssueOutcome::Issued => {}
            InvitationIssueOutcome::TooSoon(available_at) => {
                return Ok(UserInvitationOutcome::TooSoon { available_at });
            }
            InvitationIssueOutcome::AddressChanged => {
                return Ok(UserInvitationOutcome::AddressChanged {
                    current_version: model.version,
                });
            }
        }
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserInvite, Uuid::from(command.user_oid)),
        )
        .await?;
        let user = to_domain(model).map_err(map_domain_user)?;
        txn.commit().await.map_err(storage)?;
        Ok(UserInvitationOutcome::Sent {
            user: Box::new(user),
            invitation: UserInvitationStatus {
                sent_at: command.invitation.sent_at,
                expires_at: command.invitation.expires_at,
                delivery: identity_domain::email::EmailDeliveryReport::queued(
                    command.invitation.sent_at,
                ),
            },
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_management.delete"))]
    async fn delete_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserManagementRepositoryError> {
        let (txn, model) = match self
            .begin_user_write(
                &command.authority,
                command.user_oid,
                command.expected_version,
            )
            .await?
        {
            Ok(locked) => locked,
            Err(outcome) => return Ok(outcome),
        };
        if model.enabled {
            return Ok(UserManagementMutationOutcome::NotDisabled);
        }
        invalidate_access_in_txn(&txn, command.user_oid, model.id).await?;
        // Grants this user made to others stay; only the granter is dropped.
        macro_rules! drop_granter {
            ($($relation:ident),+) => {$(
                $relation::Entity::update_many()
                    .col_expr(
                        $relation::Column::GrantedByUserId,
                        Expr::value(Option::<i64>::None),
                    )
                    .filter($relation::Column::GrantedByUserId.eq(model.id))
                    .exec(&txn)
                    .await
                    .map_err(storage)?;
            )+};
        }
        drop_granter!(user_role, group_membership, group_role);
        user_role::Entity::delete_many()
            .filter(user_role::Column::UserId.eq(model.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        group_membership::Entity::delete_many()
            .filter(group_membership::Column::UserId.eq(model.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserDelete, Uuid::from(command.user_oid))
                .label(model.name.clone()),
        )
        .await?;
        UserEntity::delete_by_id(model.id)
            .exec(&txn)
            .await
            .map_err(storage)?;
        if !keeps_recoverable_administrator(&txn).await? {
            return Ok(UserManagementMutationOutcome::LastOwnerProtected);
        }
        finish_user_write(txn, model).await
    }
}

mod support;
use support::*;
