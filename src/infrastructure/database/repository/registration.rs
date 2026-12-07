//! Persistence of self-registration. The account is created in the same
//! transaction that uses up the login's registration challenge and binds the
//! login to the new account.

use async_trait::async_trait;
use identity_application::{
    authentication::login::{NewAccount, RegistrationOutcome, RegistrationRepository},
    error::AppError,
};
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    auth::{
        LoginStatus,
        challenge::{AuthenticationChallenge, ChallengeMethod, ChallengePurpose},
    },
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use serde_json::json;
use uuid::Uuid;

use super::challenge::challenge_to_domain;
use crate::database::{
    audit,
    entity::{authentication_challenge, login, user, user_credential},
    query::jsonb_exists,
};

pub struct RegistrationRepositoryImpl {
    db: DatabaseConnection,
}

impl RegistrationRepositoryImpl {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn internal(error: impl std::error::Error + Send + Sync + 'static) -> AppError {
    AppError::internal(error)
}

async fn identifier_taken<C: ConnectionTrait>(
    db: &C,
    column: user::Column,
    normalized: &str,
) -> Result<bool, AppError> {
    user::Entity::find()
        .filter(column.eq(normalized))
        .count(db)
        .await
        .map(|count| count > 0)
        .map_err(internal)
}

/// Unused registration challenges of a login that has no account yet.
fn registration_challenges() -> Condition {
    Condition::all()
        .add(authentication_challenge::Column::UserId.is_null())
        .add(authentication_challenge::Column::Method.eq(ChallengeMethod::EmailOtp.as_str()))
        .add(authentication_challenge::Column::Purpose.eq(ChallengePurpose::Registration.as_str()))
        .add(
            Expr::col((
                authentication_challenge::Entity,
                authentication_challenge::Column::ExpiresAt,
            ))
            .gt(Expr::current_timestamp()),
        )
}

/// Live logins waiting for an account.
fn unclaimed_login(oid: Uuid) -> Condition {
    Condition::all()
        .add(login::Column::Oid.eq(oid))
        .add(login::Column::Status.eq(LoginStatus::CREATED.as_str()))
        .add(login::Column::UserId.is_null())
        .add(Expr::col((login::Entity, login::Column::ExpiresAt)).gt(Expr::current_timestamp()))
}

#[async_trait]
impl RegistrationRepository for RegistrationRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.email_registered"))]
    async fn email_registered(&self, email_normalized: &str) -> Result<bool, AppError> {
        identifier_taken(&self.db, user::Column::EmailNormalized, email_normalized).await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.latest"))]
    async fn latest(&self, login_oid: Uuid) -> Result<Option<AuthenticationChallenge>, AppError> {
        authentication_challenge::Entity::find()
            .inner_join(login::Entity)
            .filter(unclaimed_login(login_oid))
            .filter(registration_challenges())
            .filter(jsonb_exists(
                (
                    authentication_challenge::Entity,
                    authentication_challenge::Column::State,
                ),
                &[],
                "verifier",
            ))
            .order_by_desc(authentication_challenge::Column::CreatedAt)
            .order_by_desc(authentication_challenge::Column::Id)
            .one(&self.db)
            .await
            .map(|challenge| challenge.map(challenge_to_domain))
            .map_err(internal)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.register"))]
    async fn register(&self, account: NewAccount) -> Result<RegistrationOutcome, AppError> {
        let txn = self.db.begin().await.map_err(internal)?;
        let Some(login_id) = login::Entity::find()
            .select_only()
            .column(login::Column::Id)
            .filter(unclaimed_login(account.login_oid))
            .lock_exclusive()
            .into_tuple::<i64>()
            .one(&txn)
            .await
            .map_err(internal)?
        else {
            return Ok(RegistrationOutcome::LinkInvalid);
        };
        let used = authentication_challenge::Entity::delete_many()
            .filter(authentication_challenge::Column::LoginId.eq(login_id))
            .filter(authentication_challenge::Column::Oid.eq(account.challenge_oid))
            .filter(registration_challenges())
            .exec(&txn)
            .await
            .map_err(internal)?;
        if used.rows_affected != 1 {
            return Ok(RegistrationOutcome::LinkInvalid);
        }
        // Checked here for a field error; the unique indexes still decide a
        // race, which then fails the transaction.
        if identifier_taken(
            &txn,
            user::Column::NameNormalized,
            &account.username_normalized,
        )
        .await?
        {
            return Ok(RegistrationOutcome::UsernameExists);
        }
        if identifier_taken(
            &txn,
            user::Column::EmailNormalized,
            &account.email_normalized,
        )
        .await?
        {
            return Ok(RegistrationOutcome::EmailExists);
        }

        let now = Timestamp::now();
        let user_oid = Uuid::new_v4();
        let username_normalized = account.username_normalized.clone();
        let email_normalized = account.email_normalized.clone();
        let model = match (user::ActiveModel {
            oid: Set(user_oid),
            name: Set(account.username),
            name_normalized: Set(account.username_normalized),
            email: Set(account.email),
            email_normalized: Set(account.email_normalized),
            // Following the emailed link proved the address.
            email_verified: Set(true),
            preferences: Set(json!({})),
            failed_attempts: Set(0),
            enabled: Set(true),
            locked: Set(false),
            created_at: Set(now.into()),
            ..Default::default()
        }
        .insert(&txn)
        .await)
        {
            Ok(model) => model,
            Err(error) => {
                let _ = txn.rollback().await;
                if identifier_taken(&self.db, user::Column::NameNormalized, &username_normalized)
                    .await?
                {
                    return Ok(RegistrationOutcome::UsernameExists);
                }
                if identifier_taken(&self.db, user::Column::EmailNormalized, &email_normalized)
                    .await?
                {
                    return Ok(RegistrationOutcome::EmailExists);
                }
                return Err(internal(error));
            }
        };
        user_credential::ActiveModel {
            oid: Set(Uuid::new_v4()),
            user_id: Set(model.id),
            r#type: Set("password".to_owned()),
            data: Set(super::user::encode_password(&account.password).map_err(internal)?),
            expires_at: Set(None),
            created_at: Set(now.into()),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(internal)?;
        let bound = login::Entity::update_many()
            .col_expr(login::Column::UserId, Expr::value(model.id))
            .col_expr(
                login::Column::SubmittedIdentifier,
                Expr::value(Option::<String>::None),
            )
            .col_expr(
                login::Column::Status,
                Expr::value(LoginStatus::IDENTIFIER_VERIFIED.as_str()),
            )
            .col_expr(login::Column::UpdatedAt, Expr::current_timestamp())
            .filter(login::Column::Id.eq(login_id))
            .filter(login::Column::Status.eq(LoginStatus::CREATED.as_str()))
            .filter(login::Column::UserId.is_null())
            .exec(&txn)
            .await
            .map_err(internal)?;
        if bound.rows_affected != 1 {
            return Ok(RegistrationOutcome::LinkInvalid);
        }
        audit::record(
            &txn,
            AuditRecord::success(AuditAction::AccountRegister, user_oid)
                .default_actor(AuditActor::user(user_oid)),
        )
        .await
        .map_err(internal)?;
        txn.commit().await.map_err(internal)?;
        Ok(RegistrationOutcome::Registered)
    }
}
