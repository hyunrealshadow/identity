use std::{future::Future, sync::Arc};

use arc_swap::ArcSwap;
use identity_application::error::AppError;
use tokio::sync::Mutex;

/// Lock-free `ArcSwap<T>` snapshot paired with a serialized refresh mutex
/// that skips swapping when the loaded value equals the active one.
pub(crate) struct ReloadableCache<T> {
    value: ArcSwap<T>,
    refresh_lock: Mutex<()>,
}

impl<T> ReloadableCache<T> {
    pub fn new(initial: T) -> Self {
        Self {
            value: ArcSwap::from_pointee(initial),
            refresh_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn current(&self) -> Arc<T> {
        self.value.load_full()
    }

    pub async fn refresh_with<F, Fut>(&self, load: F) -> Result<Option<(Arc<T>, Arc<T>)>, AppError>
    where
        T: PartialEq,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        let _guard = self.refresh_lock.lock().await;
        let next = load().await?;
        let previous = self.value.load_full();
        if *previous == next {
            return Ok(None);
        }
        let next = Arc::new(next);
        self.value.store(Arc::clone(&next));
        Ok(Some((previous, next)))
    }
}
