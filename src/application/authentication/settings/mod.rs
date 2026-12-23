//! Password, sign-in and session settings and how they are edited.

mod management;
mod password;
mod session;
mod sign_in;

pub use management::{
    AuthenticationSettings, AuthenticationSettingsGroup, AuthenticationSettingsService,
    SessionSettingsGroup,
};
pub use password::{
    ARGON2_MEMORY_COST_RANGE, ARGON2_PARALLELISM_RANGE, ARGON2_TIME_COST_RANGE,
    PASSWORD_HISTORY_COUNT_RANGE, PASSWORD_MAX_AGE_DAYS_RANGE, PASSWORD_MIN_LENGTH_RANGE,
    PasswordSettings,
};
pub use session::{
    ELEVATED_AUTHENTICATION_LIFETIME_MINUTES_RANGE, LOGIN_LIFETIME_MINUTES_RANGE,
    RECENT_AUTHENTICATION_LIFETIME_MINUTES_RANGE, SESSION_LIFETIME_HOURS_RANGE, SessionSettings,
};
pub use sign_in::{LOCKOUT_DURATION_MINUTES_RANGE, MAX_FAILED_ATTEMPTS_RANGE, SignInSettings};
