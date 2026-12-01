use std::error::Error;

mod builder;
pub mod composition;
mod install_guard;
pub mod server;
mod shutdown;
#[cfg(feature = "test-support")]
mod test_support;

pub use self::{builder::AppBuilder, shutdown::TerminationSignals};
pub use identity_infrastructure::{AppContext, AppLifecycle, AppResources, AppState};

pub type AppResult<T> = Result<T, Box<dyn Error + Send + Sync + 'static>>;

#[cfg(feature = "test-support")]
pub use test_support::{
    test_app_state_with_cors_origin, test_app_state_with_environment,
    test_app_state_with_mock_settings,
};
