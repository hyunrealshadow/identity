use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::watch;

use crate::database::session_lock::SessionLockGuard;

#[derive(Clone)]
pub struct AppLifecycle {
    shutdown_requested: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    install_lock: Arc<Mutex<Option<SessionLockGuard>>>,
}

impl Default for AppLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl AppLifecycle {
    pub fn new() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            shutdown_requested: Arc::new(AtomicBool::new(false)),
            shutdown_tx,
            install_lock: Arc::new(Mutex::new(None)),
        }
    }

    pub fn hold_install_lock(&self, guard: Option<SessionLockGuard>) {
        if let Ok(mut slot) = self.install_lock.lock() {
            *slot = guard;
        }
    }

    pub fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        self.shutdown_tx.send_replace(true);
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    #[must_use]
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::SeqCst)
    }
}

/// Wait until shutdown is requested; returns at once when it already was.
pub async fn wait_for_shutdown(lifecycle: Arc<AppLifecycle>) {
    let mut shutdown = lifecycle.subscribe_shutdown();
    let _ = shutdown.wait_for(|&requested| requested).await;
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use tokio::time::timeout;

    use super::{AppLifecycle, wait_for_shutdown};

    #[tokio::test]
    async fn a_shutdown_requested_before_waiting_is_not_missed() {
        let lifecycle = Arc::new(AppLifecycle::new());
        lifecycle.request_shutdown();
        timeout(Duration::from_secs(1), wait_for_shutdown(lifecycle))
            .await
            .expect("an earlier request ends the wait");
    }
}
