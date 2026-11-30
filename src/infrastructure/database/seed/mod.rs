use std::error::Error;

use async_trait::async_trait;
use rbac::UnifiedRbacSeed;
use sea_orm::DatabaseConnection;
use tracing::info;

use crate::{
    application::error::AppError,
    infrastructure::{config::AppConfig, database},
};

#[cfg(feature = "oidc-conformance")]
pub mod conformance;
pub mod console;
pub mod login;
pub mod oauth_resource;
pub mod rbac;
mod reconcile;
pub mod scope;
pub mod setting;
type SeedResult<T> = Result<T, Box<dyn Error + Send + Sync + 'static>>;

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

pub async fn run_all(db: &DatabaseConnection) -> Result<(), AppError> {
    let seeds: Vec<Box<dyn Seed>> = vec![
        Box::new(setting::SettingDefaultsSeed),
        // The reserved GraphQL resource must exist before any resource-owned
        // built-in API scope is inserted.
        Box::new(oauth_resource::OAuthResourceDefaultsSeed),
        Box::new(scope::BuiltInScopeSeed),
        Box::new(UnifiedRbacSeed::new()),
        Box::new(BuiltInClientsSeed),
        #[cfg(feature = "oidc-conformance")]
        Box::new(conformance::ConformanceSeed),
    ];

    for seed in seeds {
        seed.run(db).await?;
        info!(seed = seed.name(), "seed ensured");
    }

    Ok(())
}

pub async fn run_all_from_config() -> SeedResult<()> {
    let (config, _) = AppConfig::load()?;
    let db = database::connect(&config.database).await?;

    if config.database.auto_migrate {
        database::migrate(&db).await?;
    }

    run_all(&db).await.map_err(Into::into)
}
