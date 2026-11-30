//! Account security transition: all mutations commit or roll back together.
use super::*;
use identity_application::{setting::SessionSettings, user::repository::PasswordReplacementKind};
use sea_orm::{DbErr, sea_query::Query};
use user::Column as UserColumn;
use uuid::Uuid as UuidUuid;

use crate::database::entity::{
    authentication_challenge::{Column as ChallengeColumn, Entity as ChallengeEntity},
    client_authorization::{self, Column as AuthorizationColumn, Entity as AuthorizationEntity},
    login::{Column as LoginColumn, Entity as LoginEntity},
    session::{Column as SessionColumn, Entity as SessionEntity},
};

use super::super::{
    authorization_lifecycle::withdraw_user_authority_for_login_in_txn, session,
    setting::read_section,
};

impl UserCredentialRepositoryImpl {
    pub(super) async fn change_password_transaction(
        &self,
        user: UserOid,
        credential: UserCredentialOid,
        expected: &Password,
        password: &Password,
        replacement: PasswordReplacement,
    ) -> Result<u32, UserCredentialRepositoryError> {
        let (keep, kept_login, kept_status) = match replacement.kind {
            PasswordReplacementKind::Change { keep } => (keep, None, ""),
            PasswordReplacementKind::Reset { login } => (None, Some(login), "identifier_verified"),
            PasswordReplacementKind::Required { login, keep } => {
                (keep, Some(login), "password_change_required")
            }
        };
        let fail = |error| UserCredentialRepositoryError::UpdatePasswordFailed(Box::new(error));
        let txn = self.db.begin().await.map_err(fail)?;
        lock_user_credentials(&txn, user).await.map_err(fail)?;
        let owner = UserEntity::find()
            .filter(UserColumn::Oid.eq(Uuid::from(user)))
            .one(&txn)
            .await
            .map_err(fail)?
            .ok_or(UserCredentialRepositoryError::CredentialNotFound)?;
        // Match token issuance's session advisory locks before touching grants.
        let sessions = session::lock_account_sessions(&txn, owner.id)
            .await
            .map_err(fail)?;
        if let Some(keep) = keep
            && !sessions.iter().any(|s| {
                s.oid == keep.0
                    && s.status == "active"
                    && s.revoked_at.is_none()
                    && s.expires_at > Utc::now().fixed_offset()
            })
        {
            return Err(UserCredentialRepositoryError::CredentialNotFound);
        }
        // The replaced hash stays as an expired password credential for the
        // history check: every credential read ignores expired rows. Admin
        // temporary passwords are not recorded so they never displace a user
        // password from history.
        if replacement.keep_history > 0 {
            let mut record = Query::insert()
                .into_table(UserCredentialEntity)
                .columns([
                    UserCredentialColumn::Oid,
                    UserCredentialColumn::ExpiresAt,
                    UserCredentialColumn::UserId,
                    UserCredentialColumn::Type,
                    UserCredentialColumn::Data,
                    UserCredentialColumn::CreatedAt,
                    UserCredentialColumn::UpdatedAt,
                ])
                .to_owned();
            record
                .select_from(
                    UserCredentialEntity::find()
                        .select_only()
                        .expr(Expr::value(UuidUuid::new_v4()))
                        .expr(Expr::current_timestamp())
                        .columns([
                            UserCredentialColumn::UserId,
                            UserCredentialColumn::Type,
                            UserCredentialColumn::Data,
                            UserCredentialColumn::CreatedAt,
                            UserCredentialColumn::UpdatedAt,
                        ])
                        .filter(UserCredentialColumn::Oid.eq(Uuid::from(credential)))
                        .filter(UserCredentialColumn::UserId.eq(owner.id))
                        .filter(UserCredentialColumn::Type.eq("password"))
                        .filter(
                            Expr::expr(Func::coalesce([
                                json_text(
                                    (user_credential::Entity, UserCredentialColumn::Data),
                                    "temporary",
                                ),
                                Expr::value("false"),
                            ]))
                            .ne("true"),
                        )
                        .into_query(),
                )
                .map_err(|error| fail(DbErr::Custom(error.to_string())))?;
            txn.execute(&record).await.map_err(fail)?;
        }
        prune_password_history(&txn, owner.id, replacement.keep_history)
            .await
            .map_err(fail)?;
        // A semantic password replacement receives a new stable credential OID
        // in the same transaction. Credential usage-only paths keep their OID.
        // The authority fingerprint hashes this OID, never password material.
        let replacement_oid = UuidUuid::new_v4();
        let new_data = to_value(password).map_err(UserCredentialRepositoryError::Serialization)?;
        let expected_data =
            to_value(expected).map_err(UserCredentialRepositoryError::Serialization)?;
        let changed = UserCredentialEntity::update_many()
            .col_expr(UserCredentialColumn::Oid, Expr::value(replacement_oid))
            .col_expr(UserCredentialColumn::Data, Expr::value(new_data))
            .col_expr(UserCredentialColumn::UpdatedAt, Expr::current_timestamp())
            .filter(UserCredentialColumn::Oid.eq(Uuid::from(credential)))
            .filter(UserCredentialColumn::UserId.eq(owner.id))
            .filter(current_password(expected_data))
            .exec(&txn)
            .await
            .map_err(fail)?;
        if changed.rows_affected != 1 {
            return Err(UserCredentialRepositoryError::CredentialNotFound);
        }
        let keep_oid = keep.map(|s| s.0);
        let mut revoked_sessions = Condition::all().add(SessionColumn::UserId.eq(owner.id));
        if let Some(keep) = keep_oid {
            revoked_sessions = revoked_sessions.add(SessionColumn::Oid.ne(keep));
        }
        let result = SessionEntity::update_many()
            .col_expr(SessionColumn::Status, Expr::value("revoked"))
            .col_expr(SessionColumn::RevokedAt, Expr::current_timestamp())
            .col_expr(SessionColumn::UpdatedAt, Expr::current_timestamp())
            .filter(revoked_sessions.clone())
            .filter(SessionColumn::Status.eq("active"))
            .filter(SessionColumn::RevokedAt.is_null())
            .exec(&txn)
            .await
            .map_err(fail)?;
        // Invalidating pending flows also closes an already-verified password/MFA race.
        // A reset or a required change keeps the login it came from, so the
        // account can finish signing in with the new password.
        let mut pending_logins = LoginEntity::update_many()
            .col_expr(LoginColumn::Status, Expr::value("failed"))
            .col_expr(LoginColumn::UpdatedAt, Expr::current_timestamp())
            .filter(LoginColumn::UserId.eq(owner.id))
            .filter(LoginColumn::Status.is_in([
                "created",
                "identifier_verified",
                "mfa_required",
                "mfa_enrollment_required",
                "password_change_required",
            ]));
        if let Some(login) = kept_login {
            pending_logins = pending_logins.filter(
                Condition::any()
                    .add(LoginColumn::Oid.ne(login))
                    .add(LoginColumn::Status.ne(kept_status)),
            );
        }
        pending_logins.exec(&txn).await.map_err(fail)?;
        if let Some(login) = kept_login {
            let login_expiry_secs = read_section::<SessionSettings, _>(&txn)
                .await
                .unwrap_or_default()
                .login_lifetime()
                .as_secs_f64();
            let lifetime = Func::cust("make_interval").args([
                Expr::value(0i32),
                Expr::value(0i32),
                Expr::value(0i32),
                Expr::value(0i32),
                Expr::value(0i32),
                Expr::value(0i32),
                Expr::value(login_expiry_secs),
            ]);
            LoginEntity::update_many()
                .col_expr(LoginColumn::FailedAttempts, Expr::value(0i32))
                .col_expr(
                    LoginColumn::FailureReason,
                    Expr::value(Option::<String>::None),
                )
                .col_expr(
                    LoginColumn::ExpiresAt,
                    Func::greatest([
                        Expr::col((LoginEntity, LoginColumn::ExpiresAt)),
                        Expr::current_timestamp().add(lifetime),
                    ])
                    .into(),
                )
                .col_expr(LoginColumn::UpdatedAt, Expr::current_timestamp())
                .filter(LoginColumn::UserId.eq(owner.id))
                .filter(LoginColumn::Oid.eq(login))
                .filter(LoginColumn::Status.eq(kept_status))
                .exec(&txn)
                .await
                .map_err(fail)?;
        }
        // A new password fulfils a required password change.
        let required_actions = (user::Entity, UserColumn::RequiredActions);
        UserEntity::update_many()
            .col_expr(
                UserColumn::RequiredActions,
                Expr::col(required_actions).sub("change_password"),
            )
            .filter(UserColumn::Id.eq(owner.id))
            .filter(jsonb_exists(required_actions, &[], "change_password"))
            .exec(&txn)
            .await
            .map_err(fail)?;
        if matches!(replacement.kind, PasswordReplacementKind::Reset { .. }) {
            // Proving the email address ends a lockout caused by wrong passwords.
            UserEntity::update_many()
                .col_expr(UserColumn::FailedAttempts, Expr::value(0i32))
                .col_expr(UserColumn::Locked, Expr::value(false))
                .col_expr(
                    UserColumn::LockedUntil,
                    Expr::value(Option::<chrono::DateTime<chrono::FixedOffset>>::None),
                )
                .filter(UserColumn::Id.eq(owner.id))
                .filter(
                    UserColumn::LockedUntil
                        .is_not_null()
                        .or(UserColumn::Locked.eq(false)),
                )
                .exec(&txn)
                .await
                .map_err(fail)?;
        }
        // Challenges of the account's logins and sessions; an email
        // verification or invitation followed without either stays.
        ChallengeEntity::delete_many()
            .filter(ChallengeColumn::UserId.eq(owner.id))
            .filter(
                Condition::any()
                    .add(ChallengeColumn::LoginId.is_not_null())
                    .add(ChallengeColumn::SessionId.is_not_null()),
            )
            .exec(&txn)
            .await
            .map_err(fail)?;
        // Device grants are withdrawn first: redemption locks this relation before
        // inserting tokens. Tokens already redeemed are covered by the next update.
        let data = (client_authorization::Entity, AuthorizationColumn::Data);
        let device_grants = Condition::all()
            .add(AuthorizationColumn::Type.eq("device_authorization"))
            .add(json_text(data, "user_oid").eq(Uuid::from(user).to_string()));
        let revoke = || {
            AuthorizationEntity::update_many()
                .col_expr(AuthorizationColumn::RevokedAt, Expr::current_timestamp())
                .col_expr(AuthorizationColumn::UpdatedAt, Expr::current_timestamp())
                .filter(AuthorizationColumn::RevokedAt.is_null())
        };
        revoke()
            .filter(device_grants.clone())
            .exec(&txn)
            .await
            .map_err(fail)?;
        let revoked_session_oids = SessionEntity::find()
            .select_only()
            .expr(Expr::col((SessionEntity, SessionColumn::Oid)).cast_as("text"))
            .filter(revoked_sessions)
            .into_query();
        let device_grant_oids = AuthorizationEntity::find()
            .select_only()
            .expr(Expr::col((AuthorizationEntity, AuthorizationColumn::Oid)).cast_as("text"))
            .filter(device_grants)
            .into_query();
        revoke()
            .filter(AuthorizationColumn::Type.is_in([
                "authorization_code",
                "access_token",
                "refresh_token",
            ]))
            .filter(
                Condition::any()
                    .add(json_text(data, "session_oid").in_subquery(revoked_session_oids))
                    .add(
                        json_text(data, "device_authorization_oid").in_subquery(device_grant_oids),
                    ),
            )
            .exec(&txn)
            .await
            .map_err(fail)?;
        // A password change is a permanent authority boundary even when a
        // caller intentionally keeps one session: rotate the CAS token and mark
        // every subject artifact (including already consumed single-use
        // parents) withdrawn, sparing only the pending request of the active
        // reset or required-password-change login so it can finish.
        withdraw_user_authority_for_login_in_txn(
            &txn,
            owner.id,
            kept_login.map(|oid| (oid, kept_status)),
        )
        .await
        .map_err(fail)?;
        audit::record(
            &txn,
            AuditRecord::success(
                if matches!(replacement.kind, PasswordReplacementKind::Reset { .. }) {
                    AuditAction::AccountPasswordReset
                } else {
                    AuditAction::AccountPasswordChange
                },
                Uuid::from(user),
            )
            .default_actor(AuditActor::user(Uuid::from(user)))
            .with_changes(|changes| {
                changes.secret(AuditField::Password);
            }),
        )
        .await
        .map_err(fail)?;
        txn.commit().await.map_err(fail)?;
        Ok(u32::try_from(result.rows_affected).unwrap_or(u32::MAX))
    }
}

/// Keep the `keep` most recently replaced password hashes of `user_id`.
pub(crate) async fn prune_password_history<C: ConnectionTrait>(
    txn: &C,
    user_id: i64,
    keep: u32,
) -> Result<(), sea_orm::DbErr> {
    let outdated = UserCredentialEntity::find()
        .select_only()
        .column(UserCredentialColumn::Id)
        .filter(UserCredentialColumn::UserId.eq(user_id))
        .filter(replaced_passwords())
        .order_by_desc(UserCredentialColumn::ExpiresAt)
        .order_by_desc(UserCredentialColumn::Id)
        .offset(u64::from(keep))
        .into_query();
    UserCredentialEntity::delete_many()
        .filter(UserCredentialColumn::Id.in_subquery(outdated))
        .exec(txn)
        .await
        .map(|_| ())
}
