//! Public command, context and query types for instance user management.
//!
//! The API adapter constructs these values after its InputObject validators and
//! Global-ID decoding. The application service re-validates domain rules and
//! keeps secrets out of `Debug` output.

use std::fmt::{Debug, Formatter, Result as FmtResult};

use chrono::{DateTime, Utc};
use identity_domain::{
    time_zone::TimeZone,
    user::{RequiredActions, User, UserOid, repository::UserProfilePatch},
};
use uuid::Uuid;

use crate::error::{
    AppError,
    codes::{common, user_management},
};

/// Password input for user creation. It never appears in `Debug` output and is
/// never returned by a service method.
#[derive(Clone)]
pub struct UserPassword(String);

impl UserPassword {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl Debug for UserPassword {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("[REDACTED]")
    }
}

/// Create command after GraphQL shape validation. A new user gets exactly
/// one way to sign in for the first time: an initial password, or an
/// emailed invitation to set one.
#[derive(Debug, Clone)]
pub struct CreateUserCommand {
    pub username: String,
    pub email: String,
    pub password: Option<UserPassword>,
    pub send_invitation: bool,
    pub profile: UserProfilePatch,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Sparse update command. Omitted username/email preserve the current value.
#[derive(Debug, Clone)]
pub struct UpdateUserCommand {
    pub user_oid: UserOid,
    pub username: Option<String>,
    pub email: Option<String>,
    /// Mark the address verified or unverified.
    pub email_verified: Option<bool>,
    /// Replace what the next sign-in must complete; `None` keeps it.
    pub required_actions: Option<RequiredActions>,
    pub profile: UserProfilePatch,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Email a new invitation link to a user who has no password yet.
#[derive(Debug, Clone)]
pub struct SendUserInvitationCommand {
    pub user_oid: UserOid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Shared shape for enable/disable/unlock. Unlock does not enable a user.
#[derive(Debug, Clone)]
pub struct UserStateCommand {
    pub user_oid: UserOid,
    pub expected_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// Revoke the listed sessions of a user, or all of them.
#[derive(Debug, Clone)]
pub struct RevokeUserSessionsCommand {
    pub user_oid: UserOid,
    /// `None` revokes every active session.
    pub sessions: Option<Vec<Uuid>>,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

/// A user whose password an administrator replaced, with the generated
/// temporary password. The password is returned once and never stored.
pub struct UserPasswordResetResult {
    pub user: User,
    pub temporary_password: String,
}

/// List filter. All strings are free-form and treated literally, never as SQL
/// wildcards.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UserFilter {
    pub query: Option<String>,
    pub username: Option<String>,
    pub email: Option<String>,
    pub enabled: Option<bool>,
    pub locked: Option<bool>,
    pub created_from: Option<DateTime<Utc>>,
    pub created_before: Option<DateTime<Utc>>,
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

/// Normalized page request. `first`/`last` accept only 1..=100 and default to
/// 20 when neither is supplied.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserPageRequest {
    pub filter: UserFilter,
    pub order: UserOrder,
    pub page: crate::pagination::PageInput,
}

/// One management list item with its protected cursor.
pub type UserManagementPageItem = crate::pagination::PageItem<
    User,
    crate::pagination::Cursor<crate::pagination::cursor_kind::User>,
>;

/// Relay-style page with accurate boundary flags and no fabricated count.
pub type UserManagementPage =
    crate::pagination::Page<User, crate::pagination::Cursor<crate::pagination::cursor_kind::User>>;

/// Omitted stays omitted, null clears, empty/whitespace clears, and a valid
/// IANA identifier is stored under its canonical name.
fn normalize_zone_info(
    zone_info: Option<Option<String>>,
) -> Result<Option<Option<String>>, AppError> {
    let Some(value) = zone_info else {
        return Ok(None);
    };
    let Some(raw) = value else {
        return Ok(Some(None));
    };
    TimeZone::profile_patch_value(&raw)
        .map(Some)
        .map_err(|_| invalid_time_zone())
}

fn invalid_time_zone() -> AppError {
    user_management::error::ValidationFailed::new()
        .with_field_error("zone_info", common::error::InvalidTimeZone)
}

/// Validate and canonicalize a management profile patch.
///
/// Management updates cannot override a user's preferred second factor.
pub(crate) fn normalize_profile_patch(
    mut patch: UserProfilePatch,
) -> Result<UserProfilePatch, AppError> {
    patch.zone_info = normalize_zone_info(patch.zone_info)?;
    patch.preferred_mfa_method = None;
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::{UserProfilePatch, normalize_profile_patch};

    fn patch_with_zone(zone_info: Option<Option<String>>) -> UserProfilePatch {
        UserProfilePatch {
            zone_info,
            ..Default::default()
        }
    }

    #[test]
    fn zone_info_patch_preserves_omission_clears_empty_and_canonicalizes_valid_input() {
        assert_eq!(
            normalize_profile_patch(patch_with_zone(None))
                .unwrap()
                .zone_info,
            None
        );
        assert_eq!(
            normalize_profile_patch(patch_with_zone(Some(None)))
                .unwrap()
                .zone_info,
            Some(None)
        );
        assert_eq!(
            normalize_profile_patch(patch_with_zone(Some(Some(String::new()))))
                .unwrap()
                .zone_info,
            Some(None)
        );
        assert_eq!(
            normalize_profile_patch(patch_with_zone(Some(Some(" \t ".to_owned()))))
                .unwrap()
                .zone_info,
            Some(None)
        );
        assert_eq!(
            normalize_profile_patch(patch_with_zone(Some(Some("asia/tokyo".to_owned()))))
                .unwrap()
                .zone_info,
            Some(Some("Asia/Tokyo".to_owned()))
        );
    }

    #[test]
    fn invalid_zone_info_is_a_localized_zone_info_field_error() {
        let error =
            normalize_profile_patch(patch_with_zone(Some(Some("+02:00".to_owned())))).unwrap_err();

        assert_eq!(error.code(), 16000);
        let field = &error.validation().unwrap().fields()[0];
        assert_eq!(field.field(), "zone_info");
        assert_eq!(field.code(), 10010);
    }
}
