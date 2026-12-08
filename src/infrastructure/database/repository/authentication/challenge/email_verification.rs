//! Persistence of outstanding email verifications. Admission and
//! confirmation each run in one transaction that locks the account row, so
//! concurrent requests, links, and address changes are serialized.

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    authentication::{
        ChallengePurpose, ChallengeRepositoryError, DeliveryDecision, EmailVerification,
        EmailVerificationAdmission, EmailVerificationOid, EmailVerificationOutcome,
        EmailVerificationRequest,
    },
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait,
    QueryFilter, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use super::{
    super::{
        account_challenge::{self, AccountChallenge, AccountChallengeIssue},
        codec::VerificationStateRowDto,
    },
    invitation::discard_invitation_in_txn,
    query_failed,
};
use crate::{
    database::{
        entity::user::{self, Column as UserColumn, Entity as UserEntity},
        repository::audit,
        repository::{
            authorization::lifecycle::renew_user_version_in_txn, user::user_attribute_changes,
        },
    },
    email::EmailQueue,
};

const PURPOSE: ChallengePurpose = ChallengePurpose::EmailVerification;

type Verification = AccountChallenge<VerificationStateRowDto>;

fn to_domain(row: &Verification, user_oid: Uuid) -> EmailVerification {
    EmailVerification {
        oid: EmailVerificationOid::from_uuid(row.model.oid),
        user_oid: UserOid::from_uuid(user_oid),
        email: row.state.email.clone(),
        email_normalized: row.state.email_normalized.clone(),
        changes_email: row.state.email_normalized != row.state.current_email_normalized,
        sent_at: row.sent_at().unwrap_or_else(|| row.model.created_at.into()),
        expires_at: row.expires_at(),
    }
}

/// Whether a stored verification can still be followed for `account`.
fn usable(row: &Verification, account: &user::Model, now: Timestamp) -> bool {
    row.model.token_digest.is_some()
        && row.expires_at() > now
        && row.state.current_email_normalized == account.email_normalized
        && (row.state.email_normalized != account.email_normalized || !account.email_verified)
}

async fn email_taken(
    connection: &impl ConnectionTrait,
    normalized: &str,
    except_id: i64,
) -> Result<bool, DbErr> {
    Ok(UserEntity::find()
        .filter(UserColumn::EmailNormalized.eq(normalized))
        .filter(UserColumn::Id.ne(except_id))
        .one(connection)
        .await?
        .is_some())
}

/// Void the account's outstanding verification inside a transaction that
/// changes or confirms its address, keeping its delivery counter intact.
pub(in crate::database::repository) async fn discard_for_user_in_txn(
    connection: &impl ConnectionTrait,
    user_id: i64,
) -> Result<(), DbErr> {
    account_challenge::void(connection, user_id, PURPOSE, Timestamp::now()).await?;
    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "admit_email_verification"))]
pub(super) async fn admit(
    db: &DatabaseConnection,
    email_queue: &EmailQueue,
    request: EmailVerificationRequest,
) -> Result<EmailVerificationAdmission, ChallengeRepositoryError> {
    let txn = db.begin().await.map_err(query_failed)?;
    let Some(account) = UserEntity::find()
        .filter(UserColumn::Oid.eq(request.user_oid.as_uuid()))
        .lock_exclusive()
        .one(&txn)
        .await
        .map_err(query_failed)?
    else {
        return Ok(EmailVerificationAdmission::UserNotFound);
    };
    let verifies_current = request.email_normalized == account.email_normalized;
    if verifies_current && account.email_verified {
        return Ok(EmailVerificationAdmission::AlreadyVerified);
    }
    if !verifies_current
        && email_taken(&txn, &request.email_normalized, account.id)
            .await
            .map_err(query_failed)?
    {
        return Ok(EmailVerificationAdmission::EmailExists);
    }

    let now = request.now;
    let existing: Option<Verification> = account_challenge::find(&txn, account.id, PURPOSE)
        .await
        .map_err(query_failed)?;
    // The interval and limit apply to the account, whichever address
    // each email went to.
    let counter = match request.delivery.admit(
        existing.as_ref().and_then(Verification::counter).as_ref(),
        now,
    ) {
        DeliveryDecision::Admit(counter) => counter,
        DeliveryDecision::TooSoon { available_at } => {
            return Ok(EmailVerificationAdmission::TooSoon { available_at });
        }
        DeliveryDecision::LimitReached => return Ok(EmailVerificationAdmission::LimitReached),
    };
    let state = VerificationStateRowDto {
        email: request.email.clone(),
        email_normalized: request.email_normalized.clone(),
        current_email_normalized: account.email_normalized.clone(),
    };
    let model = account_challenge::issue(
        &txn,
        AccountChallengeIssue {
            user_id: account.id,
            purpose: PURPOSE,
            token_digest: &request.token_digest,
            counter,
            state: &state,
            expires_at: request.expires_at,
        },
    )
    .await
    .map_err(query_failed)?;
    let model = Verification { model, state };
    email_queue
        .enqueue(&txn, &request.message, None)
        .await
        .map_err(query_failed)?;
    txn.commit().await.map_err(query_failed)?;
    Ok(EmailVerificationAdmission::Admitted {
        verification: to_domain(&model, account.oid),
        resend_available_at: request.delivery.resend_available_at(&counter),
    })
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "pending_email_verification"))]
pub(super) async fn pending(
    db: &DatabaseConnection,
    user_oid: UserOid,
    now: Timestamp,
) -> Result<Option<EmailVerification>, ChallengeRepositoryError> {
    let Some(account) = UserEntity::find()
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .one(db)
        .await
        .map_err(query_failed)?
    else {
        return Ok(None);
    };
    let Some(row) = account_challenge::find::<VerificationStateRowDto>(db, account.id, PURPOSE)
        .await
        .map_err(query_failed)?
    else {
        return Ok(None);
    };
    Ok(usable(&row, &account, now).then(|| to_domain(&row, account.oid)))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "cancel_email_verification"))]
pub(super) async fn cancel(
    db: &DatabaseConnection,
    user_oid: UserOid,
) -> Result<bool, ChallengeRepositoryError> {
    let Some(account) = UserEntity::find()
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .one(db)
        .await
        .map_err(query_failed)?
    else {
        return Ok(false);
    };
    account_challenge::void(db, account.id, PURPOSE, Timestamp::now())
        .await
        .map_err(query_failed)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "confirm_email_verification"))]
pub(super) async fn confirm(
    db: &DatabaseConnection,
    token_digest: &str,
    now: Timestamp,
) -> Result<EmailVerificationOutcome, ChallengeRepositoryError> {
    let txn = db.begin().await.map_err(query_failed)?;
    let Some(row) =
        account_challenge::find_by_digest::<VerificationStateRowDto>(&txn, token_digest, PURPOSE)
            .await
            .map_err(query_failed)?
    else {
        return Ok(EmailVerificationOutcome::Invalid);
    };
    let Some(user_id) = row.model.user_id else {
        return Ok(EmailVerificationOutcome::Invalid);
    };
    let Some(account) = UserEntity::find_by_id(user_id)
        .lock_exclusive()
        .one(&txn)
        .await
        .map_err(query_failed)?
    else {
        return Ok(EmailVerificationOutcome::Invalid);
    };
    // Re-read under the account lock: a concurrent confirmation or new
    // request may have replaced or consumed the row.
    let Some(row) =
        account_challenge::find_by_digest::<VerificationStateRowDto>(&txn, token_digest, PURPOSE)
            .await
            .map_err(query_failed)?
            .filter(|current| current.model.id == row.model.id)
    else {
        return Ok(EmailVerificationOutcome::Invalid);
    };
    if !account.enabled || !usable(&row, &account, now) {
        return Ok(EmailVerificationOutcome::Invalid);
    }
    let changed = row.state.email_normalized != account.email_normalized;
    if changed
        && email_taken(&txn, &row.state.email_normalized, account.id)
            .await
            .map_err(query_failed)?
    {
        return Ok(EmailVerificationOutcome::EmailExists);
    }

    let before = account.clone();
    let mut active: user::ActiveModel = account.clone().into();
    if changed {
        active.email = Set(row.state.email.clone());
        active.email_normalized = Set(row.state.email_normalized.clone());
    }
    active.email_verified = Set(true);
    active.updated_at = Set(Some(now.into()));
    let mut model = match active.update(&txn).await {
        Ok(model) => model,
        Err(error) => {
            let _ = txn.rollback().await;
            if changed
                && email_taken(db, &row.state.email_normalized, account.id)
                    .await
                    .map_err(query_failed)?
            {
                return Ok(EmailVerificationOutcome::EmailExists);
            }
            return Err(query_failed(error));
        }
    };
    model.version = renew_user_version_in_txn(&txn, model.id)
        .await
        .map_err(query_failed)?
        .as_uuid();
    discard_for_user_in_txn(&txn, model.id)
        .await
        .map_err(query_failed)?;
    if changed {
        discard_invitation_in_txn(&txn, model.id)
            .await
            .map_err(query_failed)?;
    }
    audit::record(
        &txn,
        AuditRecord::success(AuditAction::AccountEmailVerify, model.oid)
            .default_actor(AuditActor::user(model.oid))
            .with_changes(|changes| user_attribute_changes(changes, &before, &model)),
    )
    .await
    .map_err(query_failed)?;
    txn.commit().await.map_err(query_failed)?;
    Ok(EmailVerificationOutcome::Verified {
        user_oid: UserOid::from_uuid(model.oid),
        email: model.email,
        changed,
    })
}
