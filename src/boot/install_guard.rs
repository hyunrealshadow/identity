use std::io::Error as IoError;

use identity_application::install::settings::InstallationSettings;
use identity_infrastructure::{
    config::DatabaseConfig,
    database::session_lock::{SessionLockGuard, try_acquire_install_lock},
    settings::AppRuntimeSettings,
};
use tracing::info;

use super::AppResult;

pub async fn ensure_install_startup_guard(
    database: &DatabaseConfig,
    settings: &AppRuntimeSettings,
) -> AppResult<Option<SessionLockGuard>> {
    let installation = settings.setting::<InstallationSettings>();
    if installation.current().initialized {
        return Ok(None);
    }

    if let Some(guard) = try_acquire_install_lock(database).await? {
        // Another instance may have finished installing since the settings
        // were loaded.
        settings.store().refresh().await?;
        if installation.current().initialized {
            guard.release().await?;
            return Ok(None);
        }
        info!("installation lock acquired for this instance");
        return Ok(Some(guard));
    }

    settings.store().refresh().await?;
    if installation.current().initialized {
        return Ok(None);
    }

    Err(Box::new(IoError::other(
        "installation is in progress on another pod; refusing startup",
    )))
}
