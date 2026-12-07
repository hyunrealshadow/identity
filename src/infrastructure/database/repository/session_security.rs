//! Serialize login completion with account-wide password replacement.
use super::{
    super::entity::login::{Column as LoginColumn, Entity as LoginEntity},
    challenge,
    session::{SessionRepositoryImpl, session_to_domain},
    shared::{encode_nonnullable_expiry, lock_session, lock_user_credentials},
};
use crate::database::timestamp::ToDb;
use crate::database::{
    audit,
    entity::{
        session,
        session::{Column as SessionColumn, Entity as SessionEntity},
        user::{Column as UserColumn, Entity as UserEntity},
    },
};
use identity_domain::audit::{AuditAction, AuditActor, AuditAuthMethod, AuditRecord};
use identity_domain::auth::{
    SessionOid,
    challenge::ChallengeBinding,
    model::Session,
    repository::{CreateSessionInput, SessionRepositoryError},
};
use jiff::Timestamp;
use sea_orm::TransactionTrait;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, sea_query::Expr,
};
use serde_json::json;
use uuid::Uuid;

pub(super) async fn lock_account_sessions(
    txn: &DatabaseTransaction,
    user_id: i64,
) -> Result<Vec<session::Model>, DbErr> {
    let sessions = SessionEntity::find()
        .filter(SessionColumn::UserId.eq(user_id))
        .order_by_asc(SessionColumn::Oid)
        .all(txn)
        .await?;
    for session in &sessions {
        lock_session(txn, SessionOid(session.oid)).await?;
    }
    // Re-read after the locks: an independent logout may have committed while
    // we waited, including revocation of the session the caller wants to keep.
    SessionEntity::find()
        .filter(SessionColumn::UserId.eq(user_id))
        .order_by_asc(SessionColumn::Oid)
        .all(txn)
        .await
}

impl SessionRepositoryImpl {
    pub(super) async fn complete_login(
        &self,
        login_oid: Uuid,
        existing: Option<SessionOid>,
        input: CreateSessionInput,
    ) -> Result<Session, SessionRepositoryError> {
        let fail = |e| SessionRepositoryError::CreateFailed(Box::new(e));
        let txn = self.db.begin().await.map_err(fail)?;
        lock_user_credentials(
            &txn,
            identity_domain::user::UserOid::from_uuid(input.user_oid),
        )
        .await
        .map_err(fail)?;
        if let Some(oid) = existing {
            lock_session(&txn, oid).await.map_err(fail)?;
        }
        let login = LoginEntity::find()
            .filter(LoginColumn::Oid.eq(login_oid))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(fail)?
            .ok_or(SessionRepositoryError::SessionNotFound)?;
        let owner = UserEntity::find()
            .filter(UserColumn::Oid.eq(input.user_oid))
            .one(&txn)
            .await
            .map_err(fail)?
            .ok_or(SessionRepositoryError::UserNotFound)?;
        let now = Timestamp::now();
        let owner_effectively_locked =
            owner.locked && owner.locked_until.is_none_or(|until| until.instant() > now);
        if login.user_id != Some(owner.id)
            || !owner.enabled
            || owner_effectively_locked
            || login.expires_at <= now.to_db()
            || !matches!(
                login.status.as_str(),
                "identifier_verified"
                    | "mfa_required"
                    | "mfa_enrollment_required"
                    | "password_change_required"
            )
        {
            return Err(SessionRepositoryError::SessionNotFound);
        }
        if let Some(bound) = login.session_id {
            let matches = match existing {
                Some(oid) => SessionEntity::find()
                    .filter(SessionColumn::Oid.eq(oid.0))
                    .filter(SessionColumn::Id.eq(bound))
                    .one(&txn)
                    .await
                    .map_err(fail)?
                    .is_some(),
                None => false,
            };
            if !matches {
                return Err(SessionRepositoryError::SessionNotFound);
            }
        }
        let now = Timestamp::now().to_db();
        let model = if let Some(oid) = existing {
            SessionEntity::update_many()
                .col_expr(
                    SessionColumn::ExpiresAt,
                    Expr::value(encode_nonnullable_expiry(input.expires_at)),
                )
                .col_expr(SessionColumn::AuthenticatedAt, Expr::value(Some(now)))
                .col_expr(SessionColumn::LastActiveAt, Expr::value(now))
                .col_expr(SessionColumn::UpdatedAt, Expr::value(Some(now)))
                .col_expr(
                    SessionColumn::Acr,
                    Expr::value(input.acr.map(|acr| acr.to_string())),
                )
                .col_expr(
                    SessionColumn::AcrExpiresAt,
                    Expr::value(input.acr_expires_at.map(|v| v.to_db())),
                )
                .col_expr(SessionColumn::Amr, Expr::value(json!(input.amr)))
                .filter(SessionColumn::Oid.eq(oid.0))
                .filter(SessionColumn::UserId.eq(owner.id))
                .filter(SessionColumn::Status.eq("active"))
                .filter(SessionColumn::RevokedAt.is_null())
                .filter(SessionColumn::ExpiresAt.gt(now))
                .exec_with_returning(&txn)
                .await
                .map_err(fail)?
                .into_iter()
                .next()
                .ok_or(SessionRepositoryError::SessionNotFound)?
        } else {
            session::ActiveModel {
                oid: Set(Uuid::new_v4()),
                user_id: Set(owner.id),
                status: Set("active".into()),
                device_name: Set(input.device_name),
                device_type: Set(input.device_type),
                os_name: Set(input.os_name),
                os_version: Set(input.os_version),
                browser_name: Set(input.browser_name),
                browser_version: Set(input.browser_version),
                user_agent: Set(input.user_agent),
                ip_address: Set(input.ip_address),
                last_active_at: Set(now),
                authenticated_at: Set(Some(now)),
                expires_at: Set(encode_nonnullable_expiry(input.expires_at)),
                created_at: Set(now),
                updated_at: Set(None),
                acr: Set(input.acr.map(|acr| acr.to_string())),
                acr_expires_at: Set(input.acr_expires_at.map(Into::into)),
                amr: Set(json!(input.amr)),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(fail)?
        };
        LoginEntity::update_many()
            .col_expr(LoginColumn::Status, Expr::value("authenticated"))
            .col_expr(LoginColumn::SessionId, Expr::value(model.id))
            .col_expr(LoginColumn::Acr, Expr::value(model.acr.clone()))
            .col_expr(LoginColumn::UpdatedAt, Expr::current_timestamp())
            .filter(LoginColumn::Oid.eq(login_oid))
            .exec(&txn)
            .await
            .map_err(fail)?;
        let action = if existing.is_some() {
            AuditAction::SessionReauthenticate
        } else {
            AuditAction::SignIn
        };
        let target = match action {
            AuditAction::SessionReauthenticate => model.oid,
            _ => owner.oid,
        };
        let mut record = AuditRecord::success(action, target)
            .actor(AuditActor::user(owner.oid))
            .auth_methods(AuditAuthMethod::from_amr_values(&input.amr));
        if let Some(client_oid) = input.client_oid {
            record = record.client(client_oid);
        }
        audit::record(&txn, record).await.map_err(fail)?;
        challenge::clear_for_binding(&txn, ChallengeBinding::Login(login_oid))
            .await
            .map_err(fail)?;
        txn.commit().await.map_err(fail)?;
        session_to_domain(model, input.user_oid)
    }
}
