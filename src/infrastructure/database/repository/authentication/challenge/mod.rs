//! Unified challenge persistence: login/session challenges, email verification,
//! invitations, and self-registration.

mod email_verification;
mod invitation;
mod registration;

use async_trait::async_trait;
use identity_domain::{
    authentication::{
        AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod, ChallengeOid,
        ChallengePurpose, ChallengeRepository, ChallengeRepositoryError,
        DeliveryChallengeAdmission, DeliveryChallengeContext, DeliveryChallengeRequest,
        DeliveryChallengeState, DeliveryChallengeStatus, DeliveryCounter, DeliveryDecision,
        EmailVerification, EmailVerificationAdmission, EmailVerificationOutcome,
        EmailVerificationRequest, InvitationAcceptance, LoginOid, LoginStatus, NewAccount,
        RegistrationOutcome,
    },
    email::OutboundEmail,
    user::{Password, User, UserInvitationStatus, UserOid},
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait, Func, IntoColumnRef, LockBehavior, LockType, SelectStatement},
};
use serde_json::json;
use uuid::Uuid;

use super::codec::{decode_challenge_payload, encode_challenge_payload, encode_delivery_state};
use crate::{
    database::{
        entity::{
            authentication_challenge::{ActiveModel, Column, Entity, Model},
            login, session, user,
        },
        timestamp::ToDb,
    },
    email::EmailQueue,
};

pub(in crate::database::repository) use email_verification::discard_for_user_in_txn;
pub(in crate::database::repository) use invitation::{
    InvitationIssueOutcome, discard_invitation_in_txn, has_password, issue_in_txn, live_passwords,
};

pub struct PgChallengeRepository {
    db: DatabaseConnection,
    email_queue: Option<EmailQueue>,
}

impl PgChallengeRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            email_queue: None,
        }
    }

    /// Let admitted outbound challenges queue their email.
    #[must_use]
    pub fn with_email_queue(mut self, email_queue: EmailQueue) -> Self {
        self.email_queue = Some(email_queue);
        self
    }

    fn require_email_queue(&self) -> Result<&EmailQueue, ChallengeRepositoryError> {
        self.email_queue
            .as_ref()
            .ok_or(ChallengeRepositoryError::EmailQueueUnavailable)
    }
}

pub(super) fn query_failed(
    error: impl std::error::Error + Send + Sync + 'static,
) -> ChallengeRepositoryError {
    ChallengeRepositoryError::QueryFailed(Box::new(error))
}

/// Live interactions that may hold challenges: `created` also admits a login
/// still at its identifier step.
fn live_login(oid: LoginOid, created: bool) -> Condition {
    let mut statuses = vec![
        LoginStatus::IDENTIFIER_VERIFIED,
        LoginStatus::MFA_REQUIRED,
        LoginStatus::MFA_ENROLLMENT_REQUIRED,
    ];
    if created {
        statuses.push(LoginStatus::CREATED);
    }
    Condition::all()
        .add(login::Column::Oid.eq(oid.as_uuid()))
        .add(login::Column::Status.is_in(statuses.iter().map(|status| status.as_str())))
        .add(unexpired((login::Entity, login::Column::ExpiresAt)))
}

fn live_session(oid: identity_domain::authentication::SessionOid) -> Condition {
    Condition::all()
        .add(session::Column::Oid.eq(oid.as_uuid()))
        .add(session::Column::Status.eq("active"))
        .add(session::Column::RevokedAt.is_null())
        .add(unexpired((session::Entity, session::Column::ExpiresAt)))
}

fn unexpired(column: impl IntoColumnRef) -> Expr {
    Expr::col(column).gt(Expr::current_timestamp())
}

/// The challenge column referencing the owner of a binding.
const fn owner_column(binding: ChallengeBinding) -> Column {
    match binding {
        ChallengeBinding::Login(_) => Column::LoginId,
        ChallengeBinding::Session(_) => Column::SessionId,
    }
}

/// Row ids of a binding's owner, whatever its state.
fn owner_ids(binding: ChallengeBinding) -> SelectStatement {
    match binding {
        ChallengeBinding::Login(oid) => login::Entity::find()
            .select_only()
            .column(login::Column::Id)
            .filter(login::Column::Oid.eq(oid.as_uuid()))
            .into_query(),
        ChallengeBinding::Session(oid) => session::Entity::find()
            .select_only()
            .column(session::Column::Id)
            .filter(session::Column::Oid.eq(oid.as_uuid()))
            .into_query(),
    }
}

/// Row id and user row id of a live owner belonging to the context's user.
async fn live_owner<C: ConnectionTrait>(
    db: &C,
    context: &ChallengeContext,
    lock: bool,
) -> Result<Option<(i64, i64)>, DbErr> {
    let user_ids = user::Entity::find()
        .select_only()
        .column(user::Column::Id)
        .filter(user::Column::Oid.eq(context.user_oid.as_uuid()))
        .into_query();
    match context.binding {
        ChallengeBinding::Login(oid) => {
            let mut owner = login::Entity::find()
                .select_only()
                .columns([login::Column::Id, login::Column::UserId])
                .filter(live_login(oid, false))
                .filter(login::Column::UserId.in_subquery(user_ids));
            if lock {
                owner = owner.lock_exclusive();
            }
            owner.into_tuple().one(db).await
        }
        ChallengeBinding::Session(oid) => {
            let mut owner = session::Entity::find()
                .select_only()
                .columns([session::Column::Id, session::Column::UserId])
                .filter(live_session(oid))
                .filter(session::Column::UserId.in_subquery(user_ids));
            if lock {
                owner = owner.lock_exclusive();
            }
            owner.into_tuple().one(db).await
        }
    }
}

/// Unexpired challenges of one kind held by a live owner and its user.
fn owned_challenges(context: &ChallengeContext, owner_id: i64, user_id: i64) -> Condition {
    Condition::all()
        .add(owner_column(context.binding).eq(owner_id))
        .add(Column::UserId.eq(user_id))
        .add(Column::Method.eq(context.method.as_str()))
        .add(Column::Purpose.eq(context.purpose.as_str()))
        .add(unexpired((Entity, Column::ExpiresAt)))
}

/// Prune a bounded batch of expired rows on writes, using the expiry index.
async fn prune_expired<C: ConnectionTrait>(db: &C) -> Result<(), DbErr> {
    let expired = Entity::find()
        .select_only()
        .column(Column::Id)
        .filter(Expr::col((Entity, Column::ExpiresAt)).lte(Expr::current_timestamp()))
        .filter(
            Condition::any()
                .add(Column::LoginId.is_not_null())
                .add(Column::SessionId.is_not_null()),
        )
        .order_by_asc(Column::ExpiresAt)
        .limit(100)
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .into_query();
    Entity::delete_many()
        .filter(Column::Id.in_subquery(expired))
        .exec(db)
        .await?;
    Ok(())
}

pub(super) fn challenge_to_domain(
    model: Model,
) -> Result<AuthenticationChallenge, ChallengeRepositoryError> {
    let method = match model.method.as_str() {
        "passkey" => ChallengeMethod::Passkey,
        "totp" => ChallengeMethod::Totp,
        "sms_otp" => ChallengeMethod::SmsOtp,
        "email_otp" => ChallengeMethod::EmailOtp,
        other => {
            return Err(ChallengeRepositoryError::CorruptedData(format!(
                "unknown challenge method {other}"
            )));
        }
    };
    let purpose = match model.purpose.as_str() {
        "authentication" => ChallengePurpose::Authentication,
        "credential_registration" => ChallengePurpose::CredentialRegistration,
        "password_reset" => ChallengePurpose::PasswordReset,
        "registration" => ChallengePurpose::Registration,
        "email_verification" => ChallengePurpose::EmailVerification,
        "invitation" => ChallengePurpose::Invitation,
        other => {
            return Err(ChallengeRepositoryError::CorruptedData(format!(
                "unknown challenge purpose {other}"
            )));
        }
    };
    let payload = decode_challenge_payload(purpose, method, model.state)?;
    Ok(AuthenticationChallenge {
        oid: ChallengeOid::from_uuid(model.oid),
        payload,
        expires_at: model.expires_at.into(),
    })
}

/// Called inside the owner's transition transaction, after locking/updating it.
pub(in crate::database::repository) async fn clear_for_binding(
    db: &impl ConnectionTrait,
    binding: ChallengeBinding,
) -> Result<(), DbErr> {
    Entity::delete_many()
        .filter(owner_column(binding).in_subquery(owner_ids(binding)))
        .exec(db)
        .await?;
    Ok(())
}

/// Void challenges bound to `login_oid` when switching accounts: delete
/// non-delivery challenges (such as WebAuthn/TOTP), while keeping outbound
/// delivery rows without verifiers so per-login send intervals and caps hold.
pub(in crate::database::repository) async fn void_for_login_switch(
    db: &impl ConnectionTrait,
    login_oid: LoginOid,
) -> Result<(), DbErr> {
    let owned = || Column::LoginId.in_subquery(owner_ids(ChallengeBinding::Login(login_oid)));
    Entity::delete_many()
        .filter(owned())
        .filter(Column::SentAt.is_null())
        .exec(db)
        .await?;
    Entity::update_many()
        .col_expr(Column::UserId, Expr::value(Option::<i64>::None))
        .col_expr(Column::TokenDigest, Expr::value(Option::<String>::None))
        .col_expr(
            Column::State,
            Expr::value(json!({ "code_expires_at": Timestamp::now() })),
        )
        .filter(owned())
        .filter(Column::SentAt.is_not_null())
        .exec(db)
        .await?;
    Ok(())
}

#[async_trait]
impl ChallengeRepository for PgChallengeRepository {
    async fn store(
        &self,
        context: ChallengeContext,
        challenge: AuthenticationChallenge,
    ) -> Result<(), ChallengeRepositoryError> {
        let txn = self.db.begin().await.map_err(query_failed)?;
        // Lock the owner first, matching login transitions and session revocation.
        // Different challenge IDs remain independent, including in multiple tabs.
        let Some((owner_id, user_id)) = live_owner(&txn, &context, true)
            .await
            .map_err(query_failed)?
        else {
            return Err(ChallengeRepositoryError::OwnerNotFound);
        };
        prune_expired(&txn).await.map_err(query_failed)?;
        let state = encode_challenge_payload(&challenge.payload)?;
        let mut model = ActiveModel {
            oid: Set(challenge.oid.as_uuid()),
            user_id: Set(Some(user_id)),
            method: Set(context.method.as_str().to_owned()),
            purpose: Set(context.purpose.as_str().to_owned()),
            state: Set(state),
            expires_at: Set(challenge.expires_at.into()),
            ..Default::default()
        };
        model.set(owner_column(context.binding), Some(owner_id).into());
        model.insert(&txn).await.map_err(query_failed)?;
        txn.commit().await.map_err(query_failed)?;
        Ok(())
    }

    async fn admit_delivery(
        &self,
        context: DeliveryChallengeContext,
        request: DeliveryChallengeRequest,
        email: Option<OutboundEmail>,
    ) -> Result<DeliveryChallengeAdmission, ChallengeRepositoryError> {
        let email_queue = match (&email, &self.email_queue) {
            (Some(_), None) => return Err(ChallengeRepositoryError::EmailQueueUnavailable),
            (_, queue) => queue.clone(),
        };
        let txn = self.db.begin().await.map_err(query_failed)?;
        let expected_user_id = match context.user_oid {
            Some(user_oid) => {
                let Some(owner) = user::Entity::find()
                    .filter(user::Column::Oid.eq(user_oid.as_uuid()))
                    .lock_exclusive()
                    .one(&txn)
                    .await
                    .map_err(query_failed)?
                else {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                };
                if let Some(expected_email) = request.expected_email_normalized.as_deref()
                    && (!owner.enabled
                        || !owner.email_verified
                        || owner.email_normalized != expected_email)
                {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                }
                Some(owner.id)
            }
            None => None,
        };

        let (owner_id, owner_expires_at) = match context.binding {
            ChallengeBinding::Login(login_oid) => {
                let Some(owner) = login::Entity::find()
                    .filter(login::Column::Oid.eq(login_oid.as_uuid()))
                    .lock_exclusive()
                    .one(&txn)
                    .await
                    .map_err(query_failed)?
                else {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                };
                let owner_expires_at = Timestamp::from(owner.expires_at);
                let Ok(status) = owner.status.parse::<LoginStatus>() else {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                };
                let status_ok = match request.required_login_status {
                    Some(required) => status == required,
                    None => matches!(
                        status,
                        LoginStatus::IDENTIFIER_VERIFIED
                            | LoginStatus::MFA_REQUIRED
                            | LoginStatus::MFA_ENROLLMENT_REQUIRED
                    ),
                };
                if !status_ok
                    || owner.user_id != expected_user_id
                    || owner_expires_at <= request.now
                {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                }
                (owner.id, owner_expires_at)
            }
            ChallengeBinding::Session(session_oid) => {
                let Some(owner) = session::Entity::find()
                    .filter(session::Column::Oid.eq(session_oid.as_uuid()))
                    .lock_exclusive()
                    .one(&txn)
                    .await
                    .map_err(query_failed)?
                else {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                };
                let owner_expires_at = Timestamp::from(owner.expires_at);
                if Some(owner.user_id) != expected_user_id
                    || owner.status != "active"
                    || owner.revoked_at.is_some()
                    || owner_expires_at <= request.now
                {
                    return Ok(DeliveryChallengeAdmission::InvalidState);
                }
                (owner.id, owner_expires_at)
            }
        };

        let existing = Entity::find()
            .filter(owner_column(context.binding).eq(owner_id))
            .filter(Column::Method.eq(context.method.as_str()))
            .filter(Column::Purpose.eq(context.purpose.as_str()))
            .order_by_desc(Column::CreatedAt)
            .order_by_desc(Column::Id)
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(query_failed)?;
        let previous = existing.as_ref().and_then(|row| {
            row.sent_at.map(|sent_at| DeliveryCounter {
                sent_at: sent_at.into(),
                send_count: row.send_count,
                window_started_at: row.window_started_at.unwrap_or(sent_at).into(),
            })
        });
        let counter = match request.policy.admit(previous.as_ref(), request.now) {
            DeliveryDecision::Admit(counter) => counter,
            DeliveryDecision::TooSoon { available_at } => {
                return Ok(DeliveryChallengeAdmission::TooSoon { available_at });
            }
            DeliveryDecision::LimitReached => return Ok(DeliveryChallengeAdmission::LimitReached),
        };
        let resend_available_at = request.policy.resend_available_at(&counter);
        let new_state = encode_delivery_state(&DeliveryChallengeState {
            code_expires_at: request.code_expires_at,
            verifier: request.verifier,
        })
        .map_err(|error| ChallengeRepositoryError::CorruptedData(error.to_string()))?;

        let row_expires_at = match context.binding {
            ChallengeBinding::Login(_) => {
                login::Entity::update_many()
                    .col_expr(
                        login::Column::ExpiresAt,
                        Func::greatest([
                            Expr::col((login::Entity, login::Column::ExpiresAt)),
                            Expr::value(request.code_expires_at.to_db()),
                        ])
                        .into(),
                    )
                    .col_expr(login::Column::UpdatedAt, Expr::value(request.now.to_db()))
                    .filter(login::Column::Id.eq(owner_id))
                    .exec(&txn)
                    .await
                    .map_err(query_failed)?;
                std::cmp::max(owner_expires_at, request.code_expires_at)
            }
            ChallengeBinding::Session(_) => owner_expires_at,
        };

        let mut sent = ActiveModel {
            sent_at: Set(Some(counter.sent_at.into())),
            send_count: Set(counter.send_count),
            window_started_at: Set(Some(counter.window_started_at.into())),
            ..Default::default()
        };
        if existing.is_none() || !request.preserve_verifier {
            sent.oid = Set(Uuid::new_v4());
            sent.user_id = Set(expected_user_id);
            sent.state = Set(new_state);
            sent.expires_at = Set(row_expires_at.into());
            sent.created_at = Set(request.now.into());
        }
        if let Some(existing) = existing {
            sent.id = Set(existing.id);
            sent.update(&txn).await.map_err(query_failed)?;
        } else {
            prune_expired(&txn).await.map_err(query_failed)?;
            sent.method = Set(context.method.as_str().to_owned());
            sent.purpose = Set(context.purpose.as_str().to_owned());
            sent.set(owner_column(context.binding), Some(owner_id).into());
            sent.insert(&txn).await.map_err(query_failed)?;
        }

        if let (Some(email), Some(queue)) = (&email, &email_queue) {
            queue
                .enqueue(&txn, email, None)
                .await
                .map_err(query_failed)?;
        }
        txn.commit().await.map_err(query_failed)?;
        Ok(DeliveryChallengeAdmission::Admitted {
            sent_at: counter.sent_at,
            send_count: counter.send_count,
            resend_available_at,
        })
    }

    async fn delivery_status(
        &self,
        binding: ChallengeBinding,
        method: ChallengeMethod,
        purpose: ChallengePurpose,
    ) -> Result<Option<DeliveryChallengeStatus>, ChallengeRepositoryError> {
        // Any live interaction, including a login still at its identifier
        // step, which is where a registration link is sent.
        let owner = match binding {
            ChallengeBinding::Login(oid) => login::Entity::find()
                .select_only()
                .column(login::Column::Id)
                .filter(live_login(oid, true))
                .into_query(),
            ChallengeBinding::Session(oid) => session::Entity::find()
                .select_only()
                .column(session::Column::Id)
                .filter(live_session(oid))
                .into_query(),
        };
        let latest = Entity::find()
            .filter(owner_column(binding).in_subquery(owner))
            .filter(Column::Method.eq(method.as_str()))
            .filter(Column::Purpose.eq(purpose.as_str()))
            .filter(unexpired((Entity, Column::ExpiresAt)))
            .filter(Column::SentAt.is_not_null())
            .order_by_desc(Column::CreatedAt)
            .order_by_desc(Column::Id)
            .one(&self.db)
            .await
            .map_err(query_failed)?;
        Ok(latest.and_then(|row| {
            Some(DeliveryChallengeStatus {
                sent_at: row.sent_at?.into(),
                send_count: row.send_count,
            })
        }))
    }

    async fn take(
        &self,
        context: ChallengeContext,
        oid: ChallengeOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        let txn = self.db.begin().await.map_err(query_failed)?;
        let Some((owner_id, user_id)) = live_owner(&txn, &context, true)
            .await
            .map_err(query_failed)?
        else {
            return Ok(None);
        };
        let taken = Entity::delete_many()
            .filter(owned_challenges(&context, owner_id, user_id))
            .filter(Column::Oid.eq(oid.as_uuid()))
            .exec_with_returning(&txn)
            .await
            .map_err(query_failed)?
            .pop();
        txn.commit().await.map_err(query_failed)?;
        taken.map(challenge_to_domain).transpose()
    }

    async fn latest(
        &self,
        context: ChallengeContext,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        let Some((owner_id, user_id)) = live_owner(&self.db, &context, false)
            .await
            .map_err(query_failed)?
        else {
            return Ok(None);
        };
        let row = Entity::find()
            .filter(owned_challenges(&context, owner_id, user_id))
            .order_by_desc(Column::CreatedAt)
            .order_by_desc(Column::Id)
            .one(&self.db)
            .await
            .map_err(query_failed)?;
        row.map(challenge_to_domain).transpose()
    }

    async fn admit_email_verification(
        &self,
        request: EmailVerificationRequest,
    ) -> Result<EmailVerificationAdmission, ChallengeRepositoryError> {
        email_verification::admit(&self.db, self.require_email_queue()?, request).await
    }

    async fn pending_email_verification(
        &self,
        user_oid: UserOid,
        now: Timestamp,
    ) -> Result<Option<EmailVerification>, ChallengeRepositoryError> {
        email_verification::pending(&self.db, user_oid, now).await
    }

    async fn cancel_email_verification(
        &self,
        user_oid: UserOid,
    ) -> Result<bool, ChallengeRepositoryError> {
        email_verification::cancel(&self.db, user_oid).await
    }

    async fn confirm_email_verification(
        &self,
        token_digest: &str,
        now: Timestamp,
    ) -> Result<EmailVerificationOutcome, ChallengeRepositoryError> {
        email_verification::confirm(&self.db, token_digest, now).await
    }

    async fn find_invitation_for_user(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserInvitationStatus>, ChallengeRepositoryError> {
        invitation::find_for_user(&self.db, user_oid).await
    }

    async fn find_invitation_by_token(
        &self,
        token_digest: &str,
        now: Timestamp,
    ) -> Result<Option<User>, ChallengeRepositoryError> {
        invitation::find_by_token(&self.db, token_digest, now).await
    }

    async fn accept_invitation(
        &self,
        token_digest: &str,
        password: &Password,
        now: Timestamp,
    ) -> Result<InvitationAcceptance, ChallengeRepositoryError> {
        invitation::accept(&self.db, token_digest, password, now).await
    }

    async fn registration_email_exists(
        &self,
        email_normalized: &str,
    ) -> Result<bool, ChallengeRepositoryError> {
        registration::email_registered(&self.db, email_normalized).await
    }

    async fn latest_registration(
        &self,
        login_oid: LoginOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError> {
        registration::latest(&self.db, login_oid).await
    }

    async fn complete_registration(
        &self,
        account: NewAccount,
    ) -> Result<RegistrationOutcome, ChallengeRepositoryError> {
        registration::register(&self.db, account).await
    }
}
