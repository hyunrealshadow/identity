use std::error::Error as StdError;

use async_trait::async_trait;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::{
    AuthenticationContextClass, LoginFailureReason, LoginStatus,
    challenge::{
        AuthenticationChallenge, ChallengeBinding, ChallengeContext, ChallengeMethod,
        ChallengePurpose, DeliveryChallengeAdmission, DeliveryChallengeContext,
        DeliveryChallengeRequest, DeliveryChallengeStatus, EmailVerification,
        EmailVerificationAdmission, EmailVerificationOutcome, EmailVerificationRequest,
        InvitationAcceptance, NewAccount, RegistrationOutcome,
    },
    model::{ActiveSession, ChallengeOid, Login, LoginOid, Session, SessionOid},
};
use crate::{
    audit::AuditFailureReason,
    email::OutboundEmail,
    pagination::{Page, PageDirection, PageItem},
    user::{Password, User, UserInvitationStatus, UserOid},
};

#[derive(Debug, Error)]
pub enum SessionRepositoryError {
    #[error("failed to query session")]
    QueryFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("database contains an unknown session status")]
    InvalidStoredStatus,

    #[error("database contains an unknown authentication context class")]
    InvalidStoredAcr,

    #[error("failed to query active sessions")]
    ListActiveFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("user not found while creating session")]
    UserNotFound,

    #[error("failed to create session")]
    CreateFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("session not found for touch")]
    SessionNotFound,

    #[error("failed to update session activity")]
    TouchFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to reauthenticate session")]
    ReauthenticateFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to revoke session")]
    RevokeFailed(#[source] Box<dyn StdError + Send + Sync>),
}

/// Stable sort key for session pagination.
///
/// Retains `Serialize` / `Deserialize` until Commit 7 moves `CursorKind::Key`
/// wire serialization into `application::pagination::codec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSortKey {
    #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
    pub last_active_at: Timestamp,
    pub id: i64,
}

/// Direction of a cursor page request.
pub type SessionPageDirection = PageDirection;

/// One page of sessions with the cursors needed by the adapter.
pub type SessionPage = Page<Session, SessionSortKey>;

pub type SessionPageItem = PageItem<Session, SessionSortKey>;

#[derive(Debug, Error)]
pub enum LoginRepositoryError {
    #[error("failed to query login")]
    QueryFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("database contains an unknown authentication context class")]
    InvalidStoredAcr,

    #[error("user not found while creating login")]
    UserNotFound,

    #[error("failed to create login")]
    CreateFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("login not found")]
    LoginNotFound,

    #[error("session not found while updating login")]
    SessionNotFound,

    #[error("failed to update login")]
    UpdateFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("invalid login state transition")]
    InvalidTransition,

    #[error("database contains an unknown login status")]
    InvalidStoredStatus,

    #[error("failed to increment login failed attempts")]
    IncrementFailedAttempts(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to reset login failed attempts")]
    ResetFailedAttempts(#[source] Box<dyn StdError + Send + Sync>),
}

#[derive(Debug, Error)]
pub enum ChallengeRepositoryError {
    #[error("challenge owner not found")]
    OwnerNotFound,

    #[error("email delivery queue unavailable")]
    EmailQueueUnavailable,

    #[error("corrupted challenge data: {0}")]
    CorruptedData(String),

    #[error("failed to query challenge")]
    QueryFailed(#[source] Box<dyn StdError + Send + Sync>),
}

#[derive(Debug)]
pub struct CreateSessionInput {
    pub user_oid: UserOid,
    /// Client application whose login established the session.
    pub client_oid: Option<Uuid>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub browser_name: Option<String>,
    pub browser_version: Option<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub expires_at: Option<Timestamp>,
    pub acr: Option<AuthenticationContextClass>,
    pub acr_expires_at: Option<Timestamp>,
    pub amr: Vec<String>,
}

// ─── SessionRepository ───────────────────────────────────────────────────────

#[async_trait]
pub trait SessionRepository: Send + Sync {
    /// Establish or renew a session only while the bound login is still active.
    /// Persistent adapters serialize this with account credential changes.
    async fn complete_authentication(
        &self,
        login_oid: LoginOid,
        existing: Option<SessionOid>,
        input: CreateSessionInput,
    ) -> Result<Session, SessionRepositoryError>;

    /// Find a session by its OID.
    async fn find_by_oid(&self, oid: SessionOid)
    -> Result<Option<Session>, SessionRepositoryError>;

    /// List every session belonging to a user, newest first. Used by security
    /// mutations that revoke other sessions; ownership is enforced by the
    /// application use case that consumes this list.
    async fn list_by_user_oid(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<Session>, SessionRepositoryError>;

    /// Cursor page over the user's active sessions.
    async fn list_active_page_by_user_oid(
        &self,
        user_oid: UserOid,
        after: Option<SessionSortKey>,
        before: Option<SessionSortKey>,
        limit: usize,
        direction: SessionPageDirection,
    ) -> Result<SessionPage, SessionRepositoryError>;

    /// Find multiple active sessions by their OIDs, joined with user data.
    ///
    /// Returns a flat read model so callers never need a separate user repo.
    async fn find_active_accounts_by_oids(
        &self,
        oids: &[SessionOid],
    ) -> Result<Vec<ActiveSession>, SessionRepositoryError>;

    /// Create a new session and return it.
    async fn create(&self, input: CreateSessionInput) -> Result<Session, SessionRepositoryError>;

    /// Atomically renew an existing active session and refresh its authentication
    /// context. The expected user prevents a login interaction from upgrading
    /// a session owned by another account.
    async fn reauthenticate_by_oid(
        &self,
        oid: SessionOid,
        expected_user_oid: UserOid,
        acr: AuthenticationContextClass,
        acr_expires_at: Timestamp,
        expires_at: Timestamp,
        amr: &[String],
    ) -> Result<Session, SessionRepositoryError>;

    /// Atomically update `last_active_at` when the session is still active,
    /// unrevoked, and unexpired.
    ///
    /// Returns `false` when no touchable session matched the OID.
    async fn touch_active_by_oid(&self, oid: SessionOid) -> Result<bool, SessionRepositoryError>;

    /// Atomically revokes the session and all authorization artifacts derived
    /// from it (authorization codes, access tokens, and refresh tokens).
    /// Ends a session. `client_oid` names the client that verifiably asked
    /// for it, such as through RP-initiated logout.
    async fn revoke_by_oid(
        &self,
        oid: SessionOid,
        revoked_at: Timestamp,
        client_oid: Option<Uuid>,
    ) -> Result<Option<Session>, SessionRepositoryError>;
}

// ─── LoginRepository ─────────────────────────────────────────────────────────

#[async_trait]
pub trait LoginRepository: Send + Sync {
    /// Find a login by its OID.
    async fn find_by_oid(&self, oid: LoginOid) -> Result<Option<Login>, LoginRepositoryError>;

    /// Create a new login record linked to the identified user, and return it.
    async fn create_pending(
        &self,
        client_oid: Uuid,
        client_authorization_oid: crate::oauth_grant::ClientAuthorizationOid,
        requested_acr_values: &[AuthenticationContextClass],
        expires_at: Timestamp,
    ) -> Result<Login, LoginRepositoryError>;

    /// Atomically bind a resolved user to a newly-created login and transition
    /// it to `identifier_verified`.
    async fn bind_user(
        &self,
        login_oid: LoginOid,
        user_oid: UserOid,
    ) -> Result<Login, LoginRepositoryError>;

    /// Move a newly-created login to `identifier_verified` without revealing
    /// whether the entered identifier matched an account: `user_oid` is the
    /// matching account, if any, and `identifier` is kept for presentation.
    async fn bind_concealed_identifier(
        &self,
        login_oid: LoginOid,
        identifier: &str,
        user_oid: Option<UserOid>,
    ) -> Result<Login, LoginRepositoryError>;

    /// Bind the session selected for this login interaction. The login
    /// starts from the methods (`amr`) that session already satisfied.
    async fn bind_session(
        &self,
        login_oid: LoginOid,
        session_oid: SessionOid,
    ) -> Result<(), LoginRepositoryError>;

    /// Update login status (and optionally link a session by session OID).
    ///
    /// `acr` is written when the login transitions to `authenticated` so that
    /// the granted ACR is recorded on the login row for audit purposes.
    async fn update_status(
        &self,
        login_oid: LoginOid,
        status: LoginStatus,
        session_oid: Option<SessionOid>,
        acr: Option<AuthenticationContextClass>,
    ) -> Result<(), LoginRepositoryError>;

    /// Roll an unfinished credential challenge back to identifier entry while
    /// preserving the login record and its original expiration time.
    async fn reset_identity(&self, login_oid: LoginOid) -> Result<(), LoginRepositoryError>;

    /// Atomically increment login `failed_attempts`, record a failure reason,
    /// and return the resulting count.
    async fn increment_failed_attempts(
        &self,
        login_oid: LoginOid,
        failure_reason: Option<LoginFailureReason>,
    ) -> Result<i32, LoginRepositoryError>;

    /// Reset login `failed_attempts` to zero.
    async fn reset_failed_attempts(&self, login_oid: LoginOid) -> Result<(), LoginRepositoryError>;

    /// Persist the authentication methods satisfied so far for this login.
    async fn record_amr(
        &self,
        login_oid: LoginOid,
        amr: &[String],
    ) -> Result<(), LoginRepositoryError>;

    /// Audit a sign-in rejected at identifier entry: no account matched
    /// (`user_oid` is `None`), or the account cannot sign in.
    async fn record_identification_failure(
        &self,
        login_oid: LoginOid,
        user_oid: Option<UserOid>,
        reason: AuditFailureReason,
    ) -> Result<(), LoginRepositoryError>;
}

// ─── ChallengeRepository ─────────────────────────────────────────────────────

#[async_trait]
pub trait ChallengeRepository: Send + Sync {
    async fn store(
        &self,
        context: ChallengeContext,
        challenge: AuthenticationChallenge,
    ) -> Result<(), ChallengeRepositoryError>;

    async fn admit_delivery(
        &self,
        context: DeliveryChallengeContext,
        request: DeliveryChallengeRequest,
        email: Option<OutboundEmail>,
    ) -> Result<DeliveryChallengeAdmission, ChallengeRepositoryError>;

    async fn delivery_status(
        &self,
        binding: ChallengeBinding,
        method: ChallengeMethod,
        purpose: ChallengePurpose,
    ) -> Result<Option<DeliveryChallengeStatus>, ChallengeRepositoryError>;

    /// Atomically claim and remove an unexpired challenge matching the context.
    async fn take(
        &self,
        context: ChallengeContext,
        oid: ChallengeOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError>;

    /// Look up the latest unexpired challenge without consuming it.
    async fn latest(
        &self,
        context: ChallengeContext,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError>;

    async fn admit_email_verification(
        &self,
        request: EmailVerificationRequest,
    ) -> Result<EmailVerificationAdmission, ChallengeRepositoryError>;

    async fn pending_email_verification(
        &self,
        user_oid: UserOid,
        now: Timestamp,
    ) -> Result<Option<EmailVerification>, ChallengeRepositoryError>;

    async fn cancel_email_verification(
        &self,
        user_oid: UserOid,
    ) -> Result<bool, ChallengeRepositoryError>;

    async fn confirm_email_verification(
        &self,
        token_digest: &str,
        now: Timestamp,
    ) -> Result<EmailVerificationOutcome, ChallengeRepositoryError>;

    async fn find_invitation_for_user(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserInvitationStatus>, ChallengeRepositoryError>;

    async fn find_invitation_by_token(
        &self,
        token_digest: &str,
        now: Timestamp,
    ) -> Result<Option<User>, ChallengeRepositoryError>;

    async fn accept_invitation(
        &self,
        token_digest: &str,
        password: &Password,
        now: Timestamp,
    ) -> Result<InvitationAcceptance, ChallengeRepositoryError>;

    async fn registration_email_exists(
        &self,
        email_normalized: &str,
    ) -> Result<bool, ChallengeRepositoryError>;

    async fn latest_registration(
        &self,
        login_oid: LoginOid,
    ) -> Result<Option<AuthenticationChallenge>, ChallengeRepositoryError>;

    async fn complete_registration(
        &self,
        account: NewAccount,
    ) -> Result<RegistrationOutcome, ChallengeRepositoryError>;
}
