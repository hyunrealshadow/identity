use std::{error::Error as StdError, io::Error as IoError};

use async_trait::async_trait;
use jiff::Timestamp;
use thiserror::Error;
use uuid::Uuid;

use crate::{
    authentication::{DeliveryPolicy, LoginOid, SessionOid},
    authorization::{ManagementAuthority, ManagementAuthorizationError},
    pagination::{Page, PageWindow},
    secret::{Sealed, SecretRef},
    user::{
        CredentialType, InvitationIssue, MfaMethod, OtpCredentialData, PasskeyOid, PasskeyRecord,
        PasskeySummary, Password, RecoveryCodeCredentialData, RequiredActions, User,
        UserCredential, UserCredentialOid, UserInvitationStatus, UserOid, UserTheme,
    },
};

#[derive(Debug, Error)]
pub enum UserRepositoryError {
    #[error("failed to query user")]
    QueryFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("user not found")]
    UserNotFound,

    #[error("username already exists")]
    UsernameExists,

    #[error("email already exists")]
    EmailExists,

    #[error("database contains an invalid user theme")]
    InvalidStoredTheme,

    #[error("database contains an invalid MFA preference")]
    InvalidStoredMfaPreference,

    #[error("database contains an invalid required action")]
    InvalidStoredRequiredActions,

    #[error("failed to update failed attempts")]
    UpdateFailedAttempts(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to reset failed attempts")]
    ResetFailedAttempts(#[source] Box<dyn StdError + Send + Sync>),

    #[error("user management authorization recheck failed")]
    Authorization(#[source] ManagementAuthorizationError),

    #[error("user management audit commit failed")]
    AuditFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("persisted user record is malformed")]
    CorruptRecord,
}

// ─── UserRepository ──────────────────────────────────────────────────────────

/// Identifier change requested by an account mutation. The normalized value is
/// computed by the use case from the raw input so the repository never
/// re-implements normalization rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserIdentifierUpdate {
    Username { value: String, normalized: String },
    Email { value: String, normalized: String },
}

/// Validated identifier pair. `value` preserves operator input; the normalized
/// value is authoritative for uniqueness and lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentifierValue {
    pub value: String,
    pub normalized: String,
}

/// Sparse profile update. `None` leaves the field unchanged, `Some(None)`
/// clears it, `Some(Some(value))` sets it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserProfilePatch {
    pub given_name: Option<Option<String>>,
    pub family_name: Option<Option<String>>,
    pub middle_name: Option<Option<String>>,
    pub nickname: Option<Option<String>>,
    pub profile: Option<Option<String>>,
    pub picture: Option<Option<String>>,
    pub website: Option<Option<String>>,
    pub gender: Option<Option<String>>,
    pub birthdate: Option<Option<String>>,
    pub zone_info: Option<Option<String>>,
    pub locale: Option<Option<String>>,
    pub theme: Option<Option<UserTheme>>,
    pub preferred_mfa_method: Option<MfaMethod>,
    pub address_formatted: Option<Option<String>>,
    pub address_street_address: Option<Option<String>>,
    pub address_locality: Option<Option<String>>,
    pub address_region: Option<Option<String>>,
    pub address_postal_code: Option<Option<String>>,
    pub address_country: Option<Option<String>>,
}

/// List filter. All strings are free-form and treated literally, never as SQL
/// wildcards.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserFilter {
    pub query: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub enabled: Option<bool>,
    pub locked: Option<bool>,
    pub created_from: Option<Timestamp>,
    pub created_before: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum UserOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
    UsernameAsc,
    UsernameDesc,
}

impl UserOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
            Self::UsernameAsc => 2,
            Self::UsernameDesc => 3,
        }
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::CreatedAtAsc),
            1 => Some(Self::CreatedAtDesc),
            2 => Some(Self::UsernameAsc),
            3 => Some(Self::UsernameDesc),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc | Self::UsernameDesc)
    }
}

/// Normalized query consumed by the repository. Filters are already trimmed,
/// lower-cased and length-checked.
#[derive(Debug, Clone)]
pub struct UserManagementQuery {
    pub filter: UserFilter,
    pub order: UserOrder,
    pub window: PageWindow,
}

pub type UserManagementPageData = Page<User>;

/// Fully prepared create. The application service has already normalized
/// identifiers, validated the password and produced the stored hash. Exactly
/// one of `password` and `invitation` is set.
///
/// `Debug` is intentionally not derived because the stored credential hash must
/// never be logged.
#[derive(Clone)]
pub struct CreateUserTransaction {
    pub username: String,
    pub username_normalized: String,
    pub email: String,
    pub email_normalized: String,
    pub password: Option<Password>,
    pub invitation: Option<InvitationIssue>,
    pub profile: UserProfilePatch,
    pub authority: ManagementAuthority,
}

/// A new invitation link for a user who has no password yet. It replaces
/// any earlier link once `delivery` admits another email.
#[derive(Debug, Clone)]
pub struct SendUserInvitationTransaction {
    pub user_oid: UserOid,
    pub invitation: InvitationIssue,
    pub delivery: DeliveryPolicy,
    pub authority: ManagementAuthority,
}

/// Business outcome of sending an invitation.
#[derive(Debug, Clone)]
pub enum UserInvitationOutcome {
    Sent {
        user: Box<User>,
        invitation: UserInvitationStatus,
    },
    UserNotFound,
    /// Disabled users cannot be invited until re-enabled.
    UserDisabled,
    /// The user already has a password.
    HasPassword,
    TooSoon {
        available_at: Timestamp,
    },
    /// The account's address is no longer the one the email was written
    /// for; nothing was stored or queued.
    AddressChanged {
        current_version: Uuid,
    },
}

/// Fully prepared sparse update.
#[derive(Debug, Clone)]
pub struct UpdateUserTransaction {
    pub user_oid: UserOid,
    pub username: Option<UserIdentifierValue>,
    pub email: Option<UserIdentifierValue>,
    /// Mark the address verified or unverified. Without it, a changed
    /// address becomes unverified.
    pub email_verified: Option<bool>,
    /// Replace what the next sign-in must complete; `None` keeps it.
    pub required_actions: Option<RequiredActions>,
    pub profile: UserProfilePatch,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

/// Fully prepared state mutation.
#[derive(Debug, Clone)]
pub struct UserStateTransaction {
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

/// Sessions of one user to revoke: the listed ones, or all of them.
#[derive(Debug, Clone)]
pub struct RevokeUserSessionsTransaction {
    pub user_oid: UserOid,
    /// `None` revokes every active session.
    pub sessions: Option<Vec<Uuid>>,
    pub authority: ManagementAuthority,
}

/// Business outcomes that are not infrastructure errors.
#[derive(Debug, Clone)]
pub enum UserManagementMutationOutcome {
    Success(Box<User>),
    UserNotFound,
    VersionConflict {
        current_version: Uuid,
    },
    LastOwnerProtected,
    UsernameExists,
    EmailExists,
    /// Only a disabled user may be deleted.
    NotDisabled,
    /// Second factors are cleared only while a password remains.
    NoPassword,
    /// A listed session is not an active session of the user.
    SessionNotFound,
}

fn management_unsupported() -> UserRepositoryError {
    UserRepositoryError::QueryFailed(Box::new(IoError::other(
        "user management operations are not configured",
    )))
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    /// Find a user by normalized email or normalized username.
    async fn find_by_identifier(&self, identifier: &str) -> Result<User, UserRepositoryError>;

    /// Find a user by external OID.
    async fn find_by_oid(&self, oid: UserOid) -> Result<Option<User>, UserRepositoryError>;

    /// Atomically increment `failed_attempts`, lock the account when the
    /// resulting count reaches `lock_threshold`, and return that count.
    async fn increment_failed_attempts(
        &self,
        user_oid: UserOid,
        lock_threshold: i32,
        lock_until: Timestamp,
    ) -> Result<i32, UserRepositoryError>;

    /// Reset `failed_attempts` to 0 and clear the lock.
    async fn reset_failed_attempts(&self, user_oid: UserOid) -> Result<(), UserRepositoryError>;

    /// Replace the username or email after uniqueness checks.
    async fn update_identifier(
        &self,
        oid: UserOid,
        update: UserIdentifierUpdate,
    ) -> Result<Option<User>, UserRepositoryError>;

    /// Apply a sparse profile patch.
    async fn update_profile(
        &self,
        oid: UserOid,
        patch: UserProfilePatch,
    ) -> Result<Option<User>, UserRepositoryError>;

    async fn count_users(&self, filter: UserFilter) -> Result<u64, UserRepositoryError> {
        let _ = filter;
        Err(management_unsupported())
    }

    async fn list_users(
        &self,
        query: UserManagementQuery,
    ) -> Result<UserManagementPageData, UserRepositoryError> {
        let _ = query;
        Err(management_unsupported())
    }

    /// Users referenced by one page of relation edges. Unknown OIDs are
    /// omitted; callers bound the list to one page.
    async fn find_users(&self, user_oids: Vec<UserOid>) -> Result<Vec<User>, UserRepositoryError> {
        let _ = user_oids;
        Err(management_unsupported())
    }

    async fn create_user(
        &self,
        command: CreateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    async fn update_user(
        &self,
        command: UpdateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    async fn set_user_enabled(
        &self,
        command: UserStateTransaction,
        enabled: bool,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = (command, enabled);
        Err(management_unsupported())
    }

    async fn unlock_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    /// Replace (or add) the password with `password`, require a change at
    /// the next sign-in, end a lockout from failed attempts, and revoke every
    /// session with its grants. The replaced hash is kept for the history
    /// check while `keep_history` allows.
    async fn reset_user_password(
        &self,
        command: UserStateTransaction,
        password: Password,
        keep_history: u32,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = (command, password, keep_history);
        Err(management_unsupported())
    }

    /// Remove the authenticator app, recovery codes and passkeys, and revoke
    /// every session with its grants. Refused while the user has no password.
    async fn reset_user_mfa(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    /// Revoke sessions of the user with the grants issued from them.
    async fn revoke_user_sessions(
        &self,
        command: RevokeUserSessionsTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    /// Store a new invitation link for a user without a password and audit
    /// it.
    async fn send_user_invitation(
        &self,
        command: SendUserInvitationTransaction,
    ) -> Result<UserInvitationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }

    /// Delete a disabled user with its credentials, sessions, consents and
    /// memberships. Grants it made to others keep their rows without it as
    /// granter; the audit log keeps the history.
    async fn delete_user(
        &self,
        command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        let _ = command;
        Err(management_unsupported())
    }
}

// ─── UserCredentialRepository ────────────────────────────────────────────────

/// What a password replacement keeps of the interaction it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordReplacementKind {
    /// Account self-service, keeping `keep` when given.
    Change { keep: Option<SessionOid> },
    /// An emailed reset from a login at its first factor. The login stays
    /// open with its failed attempts cleared, and a lockout from failed
    /// attempts ends.
    Reset { login: LoginOid },
    /// A change the sign-in of `login` requires. The login stays open to
    /// finish, keeping the session it reauthenticates.
    Required {
        login: LoginOid,
        keep: Option<SessionOid>,
    },
}

/// A password replacement and how many replaced hashes to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordReplacement {
    pub kind: PasswordReplacementKind,
    /// Replaced hashes kept for the history check; `0` keeps none.
    pub keep_history: u32,
}

#[derive(Debug, Error)]
pub enum UserCredentialRepositoryError {
    #[error("failed to query credentials")]
    QueryFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("credential not found")]
    CredentialNotFound,

    #[error("persisted credential data is corrupted: {reason}")]
    CorruptedData { reason: String },

    #[error("credential data does not match credential type {0}")]
    CredentialTypeMismatch(CredentialType),

    #[error("failed to update password credential")]
    UpdatePasswordFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to consume TOTP counter")]
    ConsumeTotpFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to replace credentials")]
    ReplaceFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("failed to delete credential")]
    DeleteFailed(#[source] Box<dyn StdError + Send + Sync>),

    #[error("recovery-code enrollment is missing or no longer matches the account")]
    InvalidMfaEnrollment,

    #[error("passkey limit of {max} reached")]
    PasskeyLimitReached { max: usize },

    #[error("cannot remove the last recoverable authorization administrator")]
    LastOwnerProtected,
}

#[async_trait]
pub trait UserCredentialRepository: Send + Sync {
    /// Find active credentials for a given user and credential type.
    ///
    /// Corrupt credential payloads are returned as repository errors; treating
    /// them as absent credentials would hide persistence corruption from the
    /// authentication flow.
    async fn find_by_user_oid_and_type(
        &self,
        user_oid: UserOid,
        credential_type: CredentialType,
    ) -> Result<Vec<UserCredential>, UserCredentialRepositoryError>;

    /// Distinct active credential types (`Password`, `Otp`, `RecoveryCode`)
    /// enrolled for `user_oid`, without loading credential secret payloads.
    async fn active_credential_types(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<CredentialType>, UserCredentialRepositoryError> {
        let mut types = Vec::new();
        for credential_type in [
            CredentialType::Password,
            CredentialType::Otp,
            CredentialType::RecoveryCode,
        ] {
            if !self
                .find_by_user_oid_and_type(user_oid, credential_type)
                .await?
                .is_empty()
            {
                types.push(credential_type);
            }
        }
        Ok(types)
    }

    /// Count active credentials of `credential_type` for `user_oid`, without
    /// loading credential secret payloads.
    async fn count_active_by_user_oid_and_type(
        &self,
        user_oid: UserOid,
        credential_type: CredentialType,
    ) -> Result<usize, UserCredentialRepositoryError> {
        Ok(self
            .find_by_user_oid_and_type(user_oid, credential_type)
            .await?
            .len())
    }

    /// Overwrite the stored [`Password`] for a credential (identified by OID).
    ///
    /// Used exclusively for transparent password rehashing; the type is
    /// constrained to [`Password`] so callers cannot accidentally serialize
    /// arbitrary data.
    async fn update_password_by_oid(
        &self,
        credential_oid: UserCredentialOid,
        expected: &Password,
        password: &Password,
    ) -> Result<(), UserCredentialRepositoryError>;

    /// Compare-and-swap the password and revoke sessions, their grants, device
    /// relations and pending logins in one transaction. The replaced hash is
    /// kept as an expired password credential while `keep_history` allows,
    /// older ones are removed, and a required password change is cleared.
    /// Failure changes nothing.
    async fn replace_password(
        &self,
        user: UserOid,
        credential: UserCredentialOid,
        expected: &Password,
        password: &Password,
        replacement: PasswordReplacement,
    ) -> Result<u32, UserCredentialRepositoryError> {
        let _ = (user, credential, expected, password, replacement);
        Err(UserCredentialRepositoryError::UpdatePasswordFailed(
            Box::new(IoError::other("atomic password changes are not configured")),
        ))
    }

    /// Hashes of the account's earlier passwords, newest first, at most
    /// `limit`.
    async fn password_history(
        &self,
        user: UserOid,
        limit: u32,
    ) -> Result<Vec<Password>, UserCredentialRepositoryError> {
        let _ = (user, limit);
        Ok(Vec::new())
    }

    /// When the current password was set, if the account has one.
    async fn password_set_at(
        &self,
        user: UserOid,
    ) -> Result<Option<Timestamp>, UserCredentialRepositoryError> {
        let _ = user;
        Ok(None)
    }

    /// Atomically stores `counter` in the OTP credential's JSONB data only if
    /// the credential still holds the seed `seed` that verified the code and
    /// `counter` is greater than the previously consumed counter.
    async fn consume_totp_counter(
        &self,
        credential_oid: UserCredentialOid,
        seed: SecretRef,
        counter: u64,
    ) -> Result<bool, UserCredentialRepositoryError>;

    /// Enables TOTP only when disabled, preserving existing recovery codes or
    /// installing the prepared batch if absent, within the same transaction.
    ///
    /// The change withdraws the user's existing authority. `enrolling_login`
    /// names a sign-in interaction that is completing with this authenticator;
    /// its pending request stays usable so that sign-in can continue.
    ///
    /// The credential is stored as `credential_oid`, the OID its seed was
    /// sealed for.
    async fn enable_totp_if_disabled(
        &self,
        user_oid: UserOid,
        credential_oid: UserCredentialOid,
        otp: Sealed<OtpCredentialData>,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        enrolling_login: Option<LoginOid>,
    ) -> Result<bool, UserCredentialRepositoryError>;

    /// Removes TOTP and removes recovery codes only if no active MFA remains.
    /// Serializes with other MFA additions, removals and recovery-code changes.
    async fn disable_totp(&self, user_oid: UserOid) -> Result<bool, UserCredentialRepositoryError>;

    /// Replaces recovery codes only while an OTP or Passkey credential exists.
    /// Implementations must evaluate the precondition and replacement
    /// atomically with other credential-group replacements for the user.
    async fn replace_recovery_codes_if_mfa_enabled(
        &self,
        user_oid: UserOid,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
    ) -> Result<bool, UserCredentialRepositoryError>;

    /// Atomically consumes one active recovery-code credential.
    async fn consume_recovery_code_by_oid(
        &self,
        credential_oid: UserCredentialOid,
    ) -> Result<bool, UserCredentialRepositoryError>;

    /// Whether the user has at least one active passkey, without loading
    /// credential payloads.
    async fn has_active_passkeys(
        &self,
        user_oid: UserOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        Ok(!self.list_passkey_summaries(user_oid).await?.is_empty())
    }

    /// List active Passkey metadata without reading verifier key material.
    async fn list_passkey_summaries(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<PasskeySummary>, UserCredentialRepositoryError> {
        let _ = user_oid;
        Ok(Vec::new())
    }

    /// List active Passkey records including opaque verifier key material.
    async fn list_passkey_records(
        &self,
        user_oid: UserOid,
    ) -> Result<Vec<PasskeyRecord>, UserCredentialRepositoryError> {
        let _ = user_oid;
        Ok(Vec::new())
    }

    /// Enforces globally unique credential IDs and the per-user active Passkey
    /// limit atomically, preserving existing recovery codes or installing a
    /// prepared batch if absent. Missing or stale recovery enrollment fails.
    async fn insert_passkey(
        &self,
        user_oid: UserOid,
        record: PasskeyRecord,
        recovery_codes: Vec<RecoveryCodeCredentialData>,
        enrolling_login: Option<LoginOid>,
    ) -> Result<(), UserCredentialRepositoryError> {
        let _ = (user_oid, record, recovery_codes, enrolling_login);
        Err(UserCredentialRepositoryError::ReplaceFailed(Box::new(
            IoError::other("passkey persistence is not configured"),
        )))
    }

    /// Compare-and-swap must reject revoked, expired, or concurrently changed credentials.
    async fn update_passkey(
        &self,
        user_oid: UserOid,
        before: &PasskeyRecord,
        after: &PasskeyRecord,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let _ = (user_oid, before, after);
        Err(UserCredentialRepositoryError::ReplaceFailed(Box::new(
            IoError::other("passkey persistence is not configured"),
        )))
    }

    /// Removes a Passkey and clears recovery codes only if no active MFA remains,
    /// atomically with other MFA mutations for the account.
    async fn delete_passkey(
        &self,
        user_oid: UserOid,
        passkey_oid: PasskeyOid,
    ) -> Result<bool, UserCredentialRepositoryError> {
        let _ = (user_oid, passkey_oid);
        Err(UserCredentialRepositoryError::DeleteFailed(Box::new(
            IoError::other("passkey persistence is not configured"),
        )))
    }
}
