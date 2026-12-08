//! PostgreSQL persistence for instance settings and initial installation.

mod install;
mod instance_setting;
mod rows;

pub use install::PgInstallRepository;
pub use instance_setting::PgInstanceSettingRepository;
pub use rows::{insert_missing_settings, read_section, write_settings};
