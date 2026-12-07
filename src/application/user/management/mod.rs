//! P2 instance user management.
//!
//! The public surface is re-exported here so adapters can use
//! `identity_application::user::management::{...}` without depending on the
//! internal file layout.

pub mod model;
pub mod service;

pub use identity_domain::user::repository::{
    CreateUserTransaction, RevokeUserSessionsTransaction, SendUserInvitationTransaction,
    UpdateUserTransaction, UserFilter, UserIdentifierValue, UserInvitationOutcome,
    UserManagementMutationOutcome, UserManagementPageData, UserManagementQuery, UserOrder,
    UserRepository, UserRepositoryError, UserStateTransaction,
};
pub use model::{
    CreateUserCommand, RevokeUserSessionsCommand, SendUserInvitationCommand, UpdateUserCommand,
    UserManagementPage, UserManagementPageItem, UserPageRequest, UserPassword,
    UserPasswordResetResult, UserStateCommand,
};
pub use service::{
    DEFAULT_PAGE_SIZE, MAX_CLIENT_MUTATION_ID_LENGTH, MAX_EMAIL_FILTER_LENGTH, MAX_PAGE_SIZE,
    MAX_QUERY_FILTER_LENGTH, MAX_REASON_LENGTH, MAX_USERNAME_FILTER_LENGTH, UserInvitations,
    UserManagementService,
};
