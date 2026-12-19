use std::sync::Arc;

use async_trait::async_trait;
use identity_application::secret::SecretSealer;
use rbac::UnifiedRbacSeed;
use sea_orm::DatabaseConnection;
use tracing::info;

use crate::application::error::AppError;

#[cfg(feature = "oidc-conformance")]
pub mod conformance;
pub mod console;
pub mod login;
pub mod oauth_resource;
pub mod rbac;
mod reconcile;
pub mod scope;
pub mod setting;

#[async_trait]
pub trait Seed: Send + Sync {
    fn name(&self) -> &'static str;

    async fn run(&self, db: &DatabaseConnection) -> Result<(), AppError>;
}

/// Both first-party clients are system-managed and reconciled on start.
pub struct BuiltInClientsSeed;

#[async_trait]
impl Seed for BuiltInClientsSeed {
    fn name(&self) -> &'static str {
        "built_in_clients"
    }

    async fn run(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        login::ensure_login_client(db).await?;
        console::ensure_installed_console_client(db).await
    }
}

/// Runs every seed. `sealer` seals the secrets a seed stores.
pub async fn run_all(
    db: &DatabaseConnection,
    #[cfg_attr(not(feature = "oidc-conformance"), allow(unused_variables))] sealer: &Arc<
        SecretSealer,
    >,
) -> Result<(), AppError> {
    let seeds: Vec<Box<dyn Seed>> = vec![
        Box::new(setting::SettingDefaultsSeed),
        // The reserved GraphQL resource must exist before any resource-owned
        // built-in API scope is inserted.
        Box::new(oauth_resource::OAuthResourceDefaultsSeed),
        Box::new(scope::BuiltInScopeSeed),
        Box::new(UnifiedRbacSeed::new()),
        Box::new(BuiltInClientsSeed),
        #[cfg(feature = "oidc-conformance")]
        Box::new(conformance::ConformanceSeed {
            sealer: Arc::clone(sealer),
        }),
    ];

    for seed in seeds {
        seed.run(db).await?;
        info!(seed = seed.name(), "seed ensured");
    }

    Ok(())
}
