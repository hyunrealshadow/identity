use std::{sync::Arc, time::Duration};

use identity_application::{
    email::settings::{
        EmailDeliverySettings, EmailPolicySettings, EmailRuntimeSettings, EmailTemplatesSettings,
    },
    error::AppError,
    openid_connect::settings::OpenIdConnectSettings,
    secret::SecretSealer,
    setting::{Setting, SettingSection},
};
use sea_orm::DatabaseConnection;

use super::{
    refresher::SettingsRefresher,
    registry::{SettingRegistry, application_setting_registry},
    store::SettingsStore,
};
use crate::{
    email::CachedEmailDelivery, key::CachedRuntimeKeyRingProvider,
    openid_connect::CachedCorsOrigins,
};

#[derive(Clone)]
pub struct AppRuntimeSettings {
    registry: Arc<SettingRegistry>,
    store: Arc<SettingsStore>,
    cors_origins: Arc<CachedCorsOrigins>,
    key_ring: Arc<CachedRuntimeKeyRingProvider>,
    email_delivery: Arc<CachedEmailDelivery>,
    secret_sealer: Arc<SecretSealer>,
}

impl AppRuntimeSettings {
    /// Loads the runtime settings and opens the stored keys with
    /// `secret_sealer`, which every service of this instance then shares.
    pub async fn from_db(
        db: DatabaseConnection,
        secret_sealer: Arc<SecretSealer>,
    ) -> Result<Self, AppError> {
        let registry = Arc::new(application_setting_registry());
        let store = Arc::new(SettingsStore::new(db.clone(), Arc::clone(&registry)).await?);
        let oidc_settings = store.setting::<OpenIdConnectSettings>();
        Ok(Self {
            store,
            cors_origins: Arc::new(CachedCorsOrigins::new(db.clone()).await?),
            key_ring: Arc::new(
                CachedRuntimeKeyRingProvider::new(
                    db.clone(),
                    oidc_settings,
                    Arc::clone(&secret_sealer),
                )
                .await?,
            ),
            email_delivery: Arc::new(
                CachedEmailDelivery::new(db, Arc::clone(&secret_sealer)).await?,
            ),
            secret_sealer,
            registry,
        })
    }

    /// Seals and opens this instance's secrets at rest.
    #[must_use]
    pub fn secret_sealer(&self) -> Arc<SecretSealer> {
        Arc::clone(&self.secret_sealer)
    }

    #[must_use]
    pub fn registry(&self) -> Arc<SettingRegistry> {
        Arc::clone(&self.registry)
    }

    #[must_use]
    pub fn setting<T: SettingSection>(&self) -> Setting<T> {
        self.store.setting::<T>()
    }

    #[must_use]
    pub fn email_settings(&self) -> EmailRuntimeSettings {
        EmailRuntimeSettings {
            delivery: self.setting::<EmailDeliverySettings>(),
            policy: self.setting::<EmailPolicySettings>(),
            templates: self.setting::<EmailTemplatesSettings>(),
        }
    }

    #[must_use]
    pub fn build_refresher(&self, refresh_interval: Duration) -> SettingsRefresher {
        let mut refresher = SettingsRefresher::new(refresh_interval);
        refresher.register(Arc::clone(&self.store));
        refresher.register(Arc::clone(&self.cors_origins));
        refresher.register(Arc::clone(&self.key_ring));
        refresher.register(Arc::clone(&self.email_delivery));
        refresher
    }

    #[must_use]
    pub fn allows_cors_origin(&self, origin: &str) -> bool {
        self.cors_origins.allows(origin)
    }

    #[must_use]
    pub fn store(&self) -> Arc<SettingsStore> {
        Arc::clone(&self.store)
    }

    #[must_use]
    pub fn cors_origins(&self) -> Arc<CachedCorsOrigins> {
        Arc::clone(&self.cors_origins)
    }

    /// The email delivery settings in force, with their secrets opened.
    #[must_use]
    pub fn email_delivery(&self) -> Arc<CachedEmailDelivery> {
        Arc::clone(&self.email_delivery)
    }

    #[must_use]
    pub fn key_ring(&self) -> Arc<CachedRuntimeKeyRingProvider> {
        Arc::clone(&self.key_ring)
    }
}
