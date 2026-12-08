//! Persistence of self-registration. The account is created in the same
//! transaction that uses up the login's registration challenge and binds the
//! login to the new account.

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    authentication::{
        AuthenticationChallenge, ChallengeMethod, ChallengePurpose, ChallengeRepositoryError,
        LoginOid, LoginStatus, NewAccount, RegistrationOutcome,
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

use super::{challenge_to_domain, query_failed};
use crate::database::{
    entity::{authentication_challenge, login, user, user_credential},
    query::jsonb_exists,
    repository::audit,
    repository::user::encode_password,
};

async fn identifier_taken<C: ConnectionTrait>(
    db: &C,
    column: user::Column,
    normalized: &str,
) -> Result<bool, ChallengeRepositoryError> {
    user::Entity::find()
        .filter(column.eq(normalized))
        .count(db)
        .await
        .map(|count| count > 0)
        .map_err(query_failed)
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
fn unclaimed_login(oid: LoginOid) -> Condition {
    Condition::all()
        .add(login::Column::Oid.eq(oid.as_uuid()))
        .add(login::Column::Status.eq(LoginStatus::CREATED.as_str()))
        .add(login::Column::UserId.is_null())
        .add(Expr::col((login::Entity, login::Column::ExpiresAt)).gt(Expr::current_timestamp()))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.email_registered"))]
pub(super) async fn email_registered(
    db: &DatabaseConnection,
    email_normalized: &str,
) -> Result<bool, ChallengeRepositoryError> {
    identifier_taken(db, user::Column::EmailNormalized, email_normalized).await
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.latest"))]
pub(super) async fn latest(
    db: &DatabaseConnection,
    login_oid: LoginOid,
) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
    let row = authentication_challenge::Entity::find()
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
        .one(db)
        .await
        .map_err(query_failed)?;
    row.map(challenge_to_domain).transpose()
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "registration.register"))]
pub(super) async fn register(
    db: &DatabaseConnection,
    account: NewAccount,
) -> Result<RegistrationOutcome, ChallengeRepositoryError> {
    let txn = db.begin().await.map_err(query_failed)?;
    let Some(login_id) = login::Entity::find()
        .select_only()
        .column(login::Column::Id)
        .filter(unclaimed_login(account.login_oid))
        .lock_exclusive()
        .into_tuple::<i64>()
        .one(&txn)
        .await
        .map_err(query_failed)?
    else {
        return Ok(RegistrationOutcome::LinkInvalid);
    };
    let used = authentication_challenge::Entity::delete_many()
        .filter(authentication_challenge::Column::LoginId.eq(login_id))
        .filter(authentication_challenge::Column::Oid.eq(account.challenge_oid.as_uuid()))
        .filter(registration_challenges())
        .exec(&txn)
        .await
        .map_err(query_failed)?;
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
            if identifier_taken(db, user::Column::NameNormalized, &username_normalized).await? {
                return Ok(RegistrationOutcome::UsernameExists);
            }
            if identifier_taken(db, user::Column::EmailNormalized, &email_normalized).await? {
                return Ok(RegistrationOutcome::EmailExists);
            }
            return Err(query_failed(error));
        }
    };
    user_credential::ActiveModel {
        oid: Set(Uuid::new_v4()),
        user_id: Set(model.id),
        r#type: Set("password".to_owned()),
        data: Set(encode_password(&account.password).map_err(query_failed)?),
        expires_at: Set(None),
        created_at: Set(now.into()),
        ..Default::default()
    }
    .insert(&txn)
    .await
    .map_err(query_failed)?;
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
        .map_err(query_failed)?;
    if bound.rows_affected != 1 {
        return Ok(RegistrationOutcome::LinkInvalid);
    }
    audit::record(
        &txn,
        AuditRecord::success(AuditAction::AccountRegister, user_oid)
            .default_actor(AuditActor::user(user_oid)),
    )
    .await
    .map_err(query_failed)?;
    txn.commit().await.map_err(query_failed)?;
    Ok(RegistrationOutcome::Registered)
}
