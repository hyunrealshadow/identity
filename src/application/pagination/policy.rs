use crate::error::{
    AppError,
    codes::{audit, graphql, rbac, user_management},
};
use identity_domain::pagination::{CursorKind, MAX_PAGE_SIZE, PaginationError, cursor_kind};

use super::codec::{CursorCodecError, CursorKeyCodec};

/// Domain error catalog selected when validating pagination inputs or cursors
/// for a [`CursorKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageErrorProfile {
    Graphql,
    Rbac,
    UserManagement,
    Audit,
}

/// Associates each [`CursorKind`] with its application error catalog.
pub trait CursorPolicy: CursorKind<Key: CursorKeyCodec> {
    const ERRORS: PageErrorProfile;
}

macro_rules! cursor_policies {
    ($profile:expr => [$($kind:ty),* $(,)?];) => {
        $(
            impl CursorPolicy for $kind {
                const ERRORS: PageErrorProfile = $profile;
            }
        )*
    };
    ($profile:expr => [$($kind:ty),* $(,)?]; $($rest:tt)+) => {
        cursor_policies!($profile => [$($kind),*];);
        cursor_policies!($($rest)+);
    };
}

cursor_policies! {
    PageErrorProfile::Rbac => [
        cursor_kind::Resource,
        cursor_kind::Scope,
        cursor_kind::Role,
        cursor_kind::UserRole,
        cursor_kind::UserRoleGrant,
        cursor_kind::EffectivePermission,
        cursor_kind::ClientScope,
        cursor_kind::Client,
        cursor_kind::Group,
        cursor_kind::GroupMembership,
        cursor_kind::GroupRole,
        cursor_kind::AccountGroup,
        cursor_kind::AccountRole,
        cursor_kind::AccountPermission,
        cursor_kind::Key,
    ];
    PageErrorProfile::UserManagement => [cursor_kind::User];
    PageErrorProfile::Graphql => [cursor_kind::Session];
    PageErrorProfile::Audit => [cursor_kind::AuditEvent];
}

pub(super) fn invalid_cursor_error(profile: PageErrorProfile) -> AppError {
    match profile {
        PageErrorProfile::Graphql => graphql::error::InvalidCursor.into_error(),
        PageErrorProfile::Rbac => rbac::error::InvalidCursor.into_error(),
        PageErrorProfile::UserManagement => user_management::error::InvalidCursor.into_error(),
        PageErrorProfile::Audit => audit::error::InvalidCursor.into_error(),
    }
}

pub(super) fn map_decode_error(profile: PageErrorProfile, error: CursorCodecError) -> AppError {
    match error {
        CursorCodecError::EmptyToken => invalid_cursor_error(profile),
        CursorCodecError::Serialize(source) | CursorCodecError::Deserialize(source) => {
            invalid_cursor_error(profile).with_source(source)
        }
        CursorCodecError::Protect(source) | CursorCodecError::Unprotect(source) => {
            invalid_cursor_error(profile).with_source(source)
        }
    }
}

/// Map boundary pagination errors to the caller's error catalog.
#[must_use]
pub fn map_pagination_error(profile: PageErrorProfile, error: PaginationError) -> AppError {
    match (profile, error) {
        (PageErrorProfile::Graphql, PaginationError::ConflictingArguments { .. }) => {
            graphql::error::PageArgumentsConflict.into_error()
        }
        (PageErrorProfile::Graphql, PaginationError::InvalidPageSize { field, max }) => {
            graphql::error::PageSizeInvalid::new(max).with_field(field)
        }
        (PageErrorProfile::Rbac, PaginationError::ConflictingArguments { .. }) => {
            rbac::error::PageArgumentsConflict.into_error()
        }
        (PageErrorProfile::Rbac, PaginationError::InvalidPageSize { field, max }) => {
            rbac::error::PageSizeInvalid::new(max).with_field(field)
        }
        (PageErrorProfile::UserManagement, PaginationError::ConflictingArguments { .. }) => {
            user_management::error::PageArgumentsConflict.into_error()
        }
        (PageErrorProfile::UserManagement, PaginationError::InvalidPageSize { field, max }) => {
            user_management::error::PageSizeInvalid::new(max).with_field(field)
        }
        (PageErrorProfile::Audit, PaginationError::ConflictingArguments { both_sizes: true }) => {
            audit::error::InvalidPageSize::new(MAX_PAGE_SIZE).into_error()
        }
        (PageErrorProfile::Audit, PaginationError::ConflictingArguments { both_sizes: false }) => {
            audit::error::InvalidCursor.into_error()
        }
        (PageErrorProfile::Audit, PaginationError::InvalidPageSize { field, max }) => {
            audit::error::InvalidPageSize::new(max).with_field(field)
        }
    }
}
