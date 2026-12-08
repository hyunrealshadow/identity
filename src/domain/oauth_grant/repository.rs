use std::error::Error;

use async_trait::async_trait;
use jiff::Timestamp;

use super::{
    device::{DeviceAuthorizationApproval, DeviceAuthorizationRequestData, DevicePollOutcome},
    model::{
        ClientAuthorization, ClientAuthorizationData, ClientAuthorizationOid,
        ClientAuthorizationType, ConsentState, PushedAuthorizationRequestData, SelectionSource,
    },
};
use crate::{
    authentication::{LoginOid, SessionOid},
    client::ClientOid,
    openid_connect::ScopeSet,
    user::UserOid,
};

#[async_trait]
pub trait GrantArtifactRepository: Send + Sync {
    /// Atomically consumes an active PAR reference belonging to this client.
    async fn consume_pushed_authorization_request(
        &self,
        digest: &str,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<Option<PushedAuthorizationRequestData>, GrantArtifactRepositoryError>;

    async fn create(
        &self,
        client_oid: ClientOid,
        data: ClientAuthorizationData,
        expires_at: Timestamp,
    ) -> Result<ClientAuthorization, GrantArtifactRepositoryError>;

    async fn find_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

    async fn update_authorization_request_selection(
        &self,
        oid: ClientAuthorizationOid,
        session_oid: SessionOid,
        user_oid: UserOid,
        protected_session_id: Option<String>,
        source: SelectionSource,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    async fn mark_authorization_request_completed(
        &self,
        oid: ClientAuthorizationOid,
        completed_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Completes a request approved by a session established before it and
    /// audits that sign-in to the client in the same transaction.
    async fn complete_authorization_request_with_existing_session(
        &self,
        oid: ClientAuthorizationOid,
        completed_at: Timestamp,
        user_oid: UserOid,
        client_oid: ClientOid,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Handles a code that is no longer active. A redeemed code is a replay:
    /// it and every token issued from it are withdrawn, and audited unless the
    /// code was withdrawn or its grant terminated before.
    async fn revoke_access_tokens_for_authorization_code(
        &self,
        authorization_code_oid: ClientAuthorizationOid,
    ) -> Result<(), GrantArtifactRepositoryError>;

    async fn revoke_if_active(
        &self,
        oid: ClientAuthorizationOid,
        type_: ClientAuthorizationType,
        now: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Spends an active refresh token and stores the tokens issued from it in
    /// one transaction, so a token is never spent without a successor. Exactly
    /// one of several concurrent rotations succeeds; the others are rejected
    /// as by [`Self::reject_spent_refresh_token`].
    async fn rotate_refresh_token(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        issued: Vec<PreparedAuthorizationRecord>,
        now: Timestamp,
    ) -> Result<RefreshRotation, GrantArtifactRepositoryError>;

    /// Handles a refresh token that is no longer active. One that was already
    /// rotated is a replay: its whole grant is terminated and audited, once per
    /// grant. One that was revoked, or whose grant already ended, is not.
    /// Implementations serialize this with writes into the same chain.
    async fn reject_spent_refresh_token(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<SpentRefreshToken, GrantArtifactRepositoryError>;

    /// Voluntary RFC 7009 revocation of one access token.
    async fn revoke_access_token_for_client(
        &self,
        access_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), GrantArtifactRepositoryError>;

    /// Voluntary revocation of a refresh grant and all tokens in its rotation chain.
    async fn revoke_refresh_grant_for_client(
        &self,
        refresh_oid: ClientAuthorizationOid,
        client_oid: ClientOid,
        now: Timestamp,
    ) -> Result<(), GrantArtifactRepositoryError>;

    async fn create_device_request(
        &self,
        client_oid: ClientOid,
        data: DeviceAuthorizationRequestData,
        expires_at: Timestamp,
    ) -> Result<ClientAuthorization, GrantArtifactRepositoryError>;

    async fn find_device_request_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

    async fn find_device_request_by_device_code_digest(
        &self,
        digest: &str,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

    async fn find_active_device_request_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

    async fn find_device_authorization_by_oid(
        &self,
        oid: ClientAuthorizationOid,
    ) -> Result<Option<ClientAuthorization>, GrantArtifactRepositoryError>;

    /// Binds a login flow to an unclaimed device request, provided no other
    /// login has already claimed it.
    async fn claim_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        login_oid: LoginOid,
        session_oid: SessionOid,
        now: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Enforces the RFC 8628 polling schedule. Returns `TooFrequent` and adds
    /// [`crate::oauth_grant::SLOW_DOWN_INCREMENT_SECONDS`] when the client
    /// polls before the current interval has elapsed.
    async fn record_device_poll(
        &self,
        request_oid: ClientAuthorizationOid,
        polled_at: Timestamp,
    ) -> Result<DevicePollOutcome, GrantArtifactRepositoryError>;

    /// Approves a pending request and creates the durable
    /// [`crate::oauth_grant::DeviceAuthorizationData`] relation in one
    /// transaction.
    async fn approve_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        approval: DeviceAuthorizationApproval,
        decided_at: Timestamp,
    ) -> Result<Option<ClientAuthorizationOid>, GrantArtifactRepositoryError>;

    async fn deny_device_request(
        &self,
        request_oid: ClientAuthorizationOid,
        user_oid: UserOid,
        decided_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Atomically consumes an approved device request and inserts all tokens
    /// issued from it in one transaction. Returns `NotRedeemable` when another
    /// caller already redeemed or revoked the request, or `AuthorizationRevoked`
    /// when the underlying [`crate::oauth_grant::DeviceAuthorizationData`]
    /// relation is no longer live.
    async fn consume_device_request_with_tokens(
        &self,
        request_oid: ClientAuthorizationOid,
        records: Vec<PreparedAuthorizationRecord>,
        now: Timestamp,
    ) -> Result<DeviceConsumeOutcome, GrantArtifactRepositoryError>;

    /// Revokes a durable device grant and every token issued under it.
    async fn revoke_device_authorization(
        &self,
        device_authorization_oid: ClientAuthorizationOid,
        revoked_at: Timestamp,
    ) -> Result<bool, GrantArtifactRepositoryError>;

    /// Revokes all durable device grants for `user_oid` (e.g. on user
    /// suspension or password change) and returns the count revoked.
    async fn revoke_device_authorizations_for_user(
        &self,
        user_oid: UserOid,
        revoked_at: Timestamp,
    ) -> Result<u64, GrantArtifactRepositoryError>;
}

#[async_trait]
pub trait UserConsentRepository: Send + Sync {
    async fn record_authorization_request_consent(
        &self,
        oid: ClientAuthorizationOid,
        consent_state: ConsentState,
        decided_at: Timestamp,
    ) -> Result<bool, UserConsentRepositoryError>;

    /// Current remembered scope approvals for this exact account and client.
    async fn user_consented_scope_names(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        resources: &[String],
    ) -> Result<Vec<String>, UserConsentRepositoryError>;

    async fn has_user_consent(
        &self,
        user_oid: UserOid,
        client_oid: ClientOid,
        requested_scope: &ScopeSet,
        resources: &[String],
    ) -> Result<bool, UserConsentRepositoryError>;
}

#[derive(Debug, thiserror::Error)]
pub enum GrantArtifactRepositoryError {
    #[error("failed to query grant artifact")]
    QueryFailed(#[source] Box<dyn Error + Send + Sync>),
    #[error("device user code collided with an active request")]
    UserCodeConflict,
    #[error("requested scope cannot be granted")]
    ScopeNotGrantable,
    #[error("corrupted grant artifact data")]
    CorruptedData(#[source] Box<dyn Error + Send + Sync>),
}

#[derive(Debug, thiserror::Error)]
pub enum UserConsentRepositoryError {
    #[error("failed to query user consent")]
    QueryFailed(#[source] Box<dyn Error + Send + Sync>),
    #[error("corrupted consent data")]
    CorruptedData(#[source] Box<dyn Error + Send + Sync>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshRotation {
    Rotated,
    Rejected(SpentRefreshToken),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpentRefreshToken {
    /// First detection of a rotated token being presented again. The grant was
    /// terminated and audited as a replay.
    Replayed,
    /// The token was revoked or its grant had already terminated or been
    /// withdrawn.
    Ended,
}

#[derive(Debug, Clone)]
pub struct PreparedAuthorizationRecord {
    pub oid: ClientAuthorizationOid,
    pub data: ClientAuthorizationData,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceConsumeOutcome {
    Consumed,
    NotRedeemable,
    AuthorizationRevoked,
}
