//! PostgreSQL persistence for instance settings and initial installation.

mod email_delivery;
mod install;
mod instance_setting;
mod rows;

pub use email_delivery::{StoredEmailDelivery, load_email_delivery};
pub use install::PgInstallRepository;
pub use instance_setting::PgInstanceSettingRepository;
pub use rows::{insert_missing_settings, read_section, write_settings};
