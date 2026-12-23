//! How settings are declared, bound, read live and edited. The settings
//! themselves belong to the modules that use them; only the addresses of the
//! installation, which every module shares, are declared here.

mod app;
pub mod application_origins;
pub mod binding;
pub mod definition;
mod editor;
pub mod error;
mod group;
pub mod management;
mod repository;
pub mod runtime;
mod sections;
#[cfg(test)]
pub(crate) mod test_support;

pub use app::AppSettings;
pub use binding::{SettingChanges, SettingsSnapshot};
pub use definition::{SettingRange, SettingRegistrar, SettingSection, SettingValidationError};
pub use editor::SettingsEditor;
pub use error::SettingError;
pub use group::SettingGroup;
pub use repository::{
    InstanceSettingRepository, InstanceSettingRepositoryError, InstanceSettingUpdatePreparer,
    PreparedInstanceSettingUpdate, UpdateInstanceSettingsTransaction,
};
pub use runtime::Setting;
pub use sections::declare_application_settings;
