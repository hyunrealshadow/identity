//! Authentication persistence: logins, sessions, and unified typed challenges.

mod account_challenge;
mod challenge;
mod codec;
mod login;
mod session;

pub use account_challenge::record_delivery;
pub use challenge::PgChallengeRepository;
pub(super) use challenge::{
    InvitationIssueOutcome, discard_for_user_in_txn, discard_invitation_in_txn, has_password,
    issue_in_txn, live_passwords,
};
pub use login::PgLoginRepository;
pub use session::PgSessionRepository;
pub(super) use session::lock_account_sessions;
