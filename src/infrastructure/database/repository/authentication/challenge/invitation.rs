//! Persistence of outstanding invitations. Accepting one runs in a single
//! transaction that locks the account's credentials and row, so it cannot
//! race an administrator setting a password, changing the address, or
//! sending a new link.

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditField, AuditRecord},
    authentication::{
        ChallengePurpose, ChallengeRepositoryError, DeliveryDecision, DeliveryPolicy,
        InvitationAcceptance,
    },
    email::EmailDeliveryReport,
    user::{InvitationIssue, Password, RequiredAction, User, UserInvitationStatus, UserOid},
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr,
    EntityTrait, QueryFilter, QuerySelect, SelectExt, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use super::{
    super::{
        account_challenge::{self, AccountChallenge, AccountChallengeIssue},
        codec::InvitationStateRowDto,
    },
    email_verification::discard_for_user_in_txn,
    query_failed,
};
use crate::{
    database::{
        entity::{
            user::{self, Column as UserColumn, Entity as UserEntity},
            user_credential,
        },
        repository::audit,
        repository::{
            authorization::lifecycle::renew_user_version_in_txn,
            shared::lock_user_credentials,
            user::{encode_password, required_actions_value, stored_required_actions, to_domain},
        },
    },
    email::EmailQueue,
};

const PURPOSE: ChallengePurpose = ChallengePurpose::Invitation;

type Invitation = AccountChallenge<InvitationStateRowDto>;

/// Unexpired password credentials of one user; a replaced one is kept expired.
pub(in crate::database::repository) fn live_passwords(
    user_id: i64,
) -> sea_orm::Select<user_credential::Entity> {
    user_credential::Entity::find()
        .filter(user_credential::Column::UserId.eq(user_id))
        .filter(user_credential::Column::Type.eq("password"))
        .filter(
            Condition::any()
                .add(user_credential::Column::ExpiresAt.is_null())
                .add(
                    Expr::col((user_credential::Entity, user_credential::Column::ExpiresAt))
                        .gt(Expr::current_timestamp()),
                ),
        )
}

pub(in crate::database::repository) async fn has_password<C: ConnectionTrait>(
    db: &C,
    user_id: i64,
) -> Result<bool, DbErr> {
    live_passwords(user_id).exists(db).await
}

/// What became of a new invitation link.
pub(in crate::database::repository) enum InvitationIssueOutcome {
    /// Stored, and its email queued.
    Issued,
    /// Another email is not admitted before this time.
    TooSoon(Timestamp),
    /// The account no longer has the address the email was written for.
    AddressChanged,
}

/// Store `invitation` as the account's only one and queue its email, inside
/// the transaction that holds the account row lock with the account's
/// current normalized address `email_normalized`.
pub(in crate::database::repository) async fn issue_in_txn<C: ConnectionTrait>(
    txn: &C,
    email_queue: &EmailQueue,
    user_id: i64,
    email_normalized: &str,
    invitation: &InvitationIssue,
    delivery: DeliveryPolicy,
) -> Result<InvitationIssueOutcome, DbErr> {
    if invitation.recipient_normalized != email_normalized {
        return Ok(InvitationIssueOutcome::AddressChanged);
    }
    let previous: Option<Invitation> = account_challenge::find(txn, user_id, PURPOSE).await?;
    let previous_counter = previous.as_ref().and_then(Invitation::counter);
    let counter = match delivery.admit(previous_counter.as_ref(), invitation.sent_at) {
        DeliveryDecision::Admit(counter) => counter,
        DeliveryDecision::TooSoon { available_at } => {
            return Ok(InvitationIssueOutcome::TooSoon(available_at));
        }
        // Only with a policy that limits sends; the earliest is the end of
        // the current window.
        DeliveryDecision::LimitReached => {
            let window_end = previous_counter
                .zip(delivery.window)
                .and_then(|(counter, window)| {
                    jiff::SignedDuration::try_from(window)
                        .ok()
                        .and_then(|window| counter.window_started_at.checked_add(window).ok())
                })
                .unwrap_or(Timestamp::MAX);
            return Ok(InvitationIssueOutcome::TooSoon(window_end));
        }
    };
    let stored = account_challenge::issue(
        txn,
        AccountChallengeIssue {
            user_id,
            purpose: PURPOSE,
            token_digest: &invitation.token_digest,
            counter,
            state: &InvitationStateRowDto {
                email_normalized: email_normalized.to_owned(),
                delivery: Some(EmailDeliveryReport::queued(invitation.sent_at).into()),
            },
            expires_at: invitation.expires_at,
        },
    )
    .await?;
    email_queue
        .enqueue(txn, &invitation.email, Some(stored.oid))
        .await?;
    Ok(InvitationIssueOutcome::Issued)
}

/// Remove the account's outstanding invitation, if any.
pub(in crate::database::repository) async fn discard_invitation_in_txn<C: ConnectionTrait>(
    txn: &C,
    user_id: i64,
) -> Result<(), DbErr> {
    account_challenge::discard(txn, user_id, PURPOSE).await?;
    Ok(())
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_invitation.find_for_user"))]
pub(super) async fn find_for_user(
    db: &DatabaseConnection,
    user_oid: UserOid,
) -> Result<Option<UserInvitationStatus>, ChallengeRepositoryError> {
    // An invitation sent to an earlier address, or to an account that
    // has since got a password, no longer applies.
    let Some(account) = UserEntity::find()
        .filter(UserColumn::Oid.eq(user_oid.as_uuid()))
        .one(db)
        .await
        .map_err(query_failed)?
    else {
        return Ok(None);
    };
    let Some(invitation) =
        account_challenge::find::<InvitationStateRowDto>(db, account.id, PURPOSE)
            .await
            .map_err(query_failed)?
            .filter(|invitation| invitation.state.email_normalized == account.email_normalized)
    else {
        return Ok(None);
    };
    if has_password(db, account.id).await.map_err(query_failed)? {
        return Ok(None);
    }
    let sent_at = invitation
        .sent_at()
        .unwrap_or_else(|| invitation.model.created_at.into());
    Ok(Some(UserInvitationStatus {
        sent_at,
        expires_at: invitation.expires_at(),
        delivery: invitation
            .state
            .delivery
            .map(EmailDeliveryReport::from)
            .unwrap_or_else(|| EmailDeliveryReport::queued(sent_at)),
    }))
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_invitation.find_by_token"))]
pub(super) async fn find_by_token(
    db: &DatabaseConnection,
    token_digest: &str,
    now: Timestamp,
) -> Result<Option<User>, ChallengeRepositoryError> {
    let Some(invitation) =
        account_challenge::find_by_digest::<InvitationStateRowDto>(db, token_digest, PURPOSE)
            .await
            .map_err(query_failed)?
    else {
        return Ok(None);
    };
    let Some(user_id) = invitation.model.user_id else {
        return Ok(None);
    };
    let Some(account) = UserEntity::find_by_id(user_id)
        .one(db)
        .await
        .map_err(query_failed)?
    else {
        return Ok(None);
    };
    if !usable(&invitation, &account, now)
        || has_password(db, account.id).await.map_err(query_failed)?
    {
        return Ok(None);
    }
    to_domain(account).map(Some).map_err(query_failed)
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "user_invitation.accept"))]
pub(super) async fn accept(
    db: &DatabaseConnection,
    token_digest: &str,
    password: &Password,
    now: Timestamp,
) -> Result<InvitationAcceptance, ChallengeRepositoryError> {
    let txn = db.begin().await.map_err(query_failed)?;
    let Some(invitation) =
        account_challenge::find_by_digest::<InvitationStateRowDto>(&txn, token_digest, PURPOSE)
            .await
            .map_err(query_failed)?
    else {
        return Ok(InvitationAcceptance::Invalid);
    };
    let Some(user_id) = invitation.model.user_id else {
        return Ok(InvitationAcceptance::Invalid);
    };
    let Some(account) = UserEntity::find_by_id(user_id)
        .one(&txn)
        .await
        .map_err(query_failed)?
    else {
        return Ok(InvitationAcceptance::Invalid);
    };
    // Lock order of every credential write: credentials, then the row.
    lock_user_credentials(&txn, UserOid::from_uuid(account.oid))
        .await
        .map_err(query_failed)?;
    let Some(account) = UserEntity::find()
        .filter(UserColumn::Id.eq(account.id))
        .lock_exclusive()
        .one(&txn)
        .await
        .map_err(query_failed)?
    else {
        return Ok(InvitationAcceptance::Invalid);
    };
    // Re-read under the locks: a new link or a password may have
    // replaced this one in the meantime.
    let invitation_id = invitation.model.id;
    let Some(invitation) =
        account_challenge::find_by_digest::<InvitationStateRowDto>(&txn, token_digest, PURPOSE)
            .await
            .map_err(query_failed)?
            .filter(|current| current.model.id == invitation_id)
    else {
        return Ok(InvitationAcceptance::Invalid);
    };
    if !usable(&invitation, &account, now)
        || has_password(&txn, account.id).await.map_err(query_failed)?
    {
        return Ok(InvitationAcceptance::Invalid);
    }

    let data = encode_password(password).map_err(query_failed)?;
    user_credential::ActiveModel {
        oid: Set(Uuid::new_v4()),
        user_id: Set(account.id),
        r#type: Set("password".to_owned()),
        data: Set(data),
        expires_at: Set(None),
        created_at: Set(now.into()),
        ..Default::default()
    }
    .insert(&txn)
    .await
    .map_err(query_failed)?;
    let verified_now = !account.email_verified;
    let mut required_actions =
        stored_required_actions(&account.required_actions).map_err(query_failed)?;
    let cleared_change_password = required_actions.remove(&RequiredAction::ChangePassword);
    let before_actions = account.required_actions.clone();
    let after_actions = if cleared_change_password {
        Some(required_actions_value(&required_actions))
    } else {
        None
    };
    let mut active: user::ActiveModel = account.clone().into();
    active.email_verified = Set(true);
    if let Some(updated_actions) = after_actions.clone() {
        active.required_actions = Set(updated_actions);
    }
    active.updated_at = Set(Some(now.into()));
    let model = active.update(&txn).await.map_err(query_failed)?;
    renew_user_version_in_txn(&txn, model.id)
        .await
        .map_err(query_failed)?;
    discard_invitation_in_txn(&txn, model.id)
        .await
        .map_err(query_failed)?;
    // The address is now verified, so a pending verification of it is moot.
    discard_for_user_in_txn(&txn, model.id)
        .await
        .map_err(query_failed)?;
    audit::record(
        &txn,
        AuditRecord::success(AuditAction::AccountInvitationAccept, model.oid)
            .default_actor(AuditActor::user(model.oid))
            .with_changes(|changes| {
                changes.secret(AuditField::Password);
                if verified_now {
                    changes.diff(AuditField::EmailVerified, &false, &true);
                }
                if let Some(after_actions) = &after_actions {
                    changes.members(
                        AuditField::RequiredActions,
                        before_actions
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(serde_json::Value::as_str),
                        after_actions
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(serde_json::Value::as_str),
                    );
                }
            }),
    )
    .await
    .map_err(query_failed)?;
    txn.commit().await.map_err(query_failed)?;
    Ok(InvitationAcceptance::Accepted {
        user_oid: UserOid::from_uuid(model.oid),
    })
}

/// Whether the invitation still applies to the account as it is now.
fn usable(invitation: &Invitation, account: &user::Model, now: Timestamp) -> bool {
    account.enabled
        && invitation.state.email_normalized == account.email_normalized
        && invitation.expires_at() > now
}
