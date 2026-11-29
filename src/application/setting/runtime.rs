use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;

use super::{EmailDeliverySettings, EmailPolicySettings, EmailTemplatesSettings};
use crate::application::error::AppError;

#[async_trait]
pub trait RefreshableSetting: Send + Sync {
    fn key(&self) -> &'static str;

    async fn refresh_value(&self) -> Result<(), AppError>;
}

/// Read handle to the live value of a typed setting section `T`.
///
/// Readers call [`Self::current`] or [`Self::value`] lock-free, and unit tests
/// construct instances with [`Self::fixed`] or [`Self::default`].
pub struct Setting<T>(Arc<ArcSwap<T>>);

impl<T> Clone for Setting<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: Default> Default for Setting<T> {
    fn default() -> Self {
        Self::fixed(T::default())
    }
}

impl<T> Setting<T> {
    /// Creates a fixed, non-reloading handle for tests or defaults.
    #[must_use]
    pub fn fixed(value: T) -> Self {
        Self(Arc::new(ArcSwap::from_pointee(value)))
    }

    /// Wraps a shared `ArcSwap<T>` slot managed by an infrastructure store.
    #[must_use]
    pub fn from_shared(slot: Arc<ArcSwap<T>>) -> Self {
        Self(slot)
    }

    /// Returns the active snapshot of `T`.
    #[must_use]
    pub fn current(&self) -> Arc<T> {
        self.0.load_full()
    }
}

impl<T: Clone> Setting<T> {
    /// Clones the active value of `T`.
    #[must_use]
    pub fn value(&self) -> T {
        (**self.0.load()).clone()
    }
}

/// Live email settings shared by flows that enqueue or send outbound email.
#[derive(Clone, Default)]
pub struct EmailRuntimeSettings {
    pub delivery: Setting<EmailDeliverySettings>,
    pub policy: Setting<EmailPolicySettings>,
    pub templates: Setting<EmailTemplatesSettings>,
}
