use std::{
    io::{Error, ErrorKind},
    sync::Arc,
};

use identity_application::{error::codes::install as install_codes, install::InstallInput};
use identity_domain::key::JwaSigningAlgorithm;
use identity_infrastructure::{
    AppContext, AppLifecycle, AppResources, AppState,
    auth::workload::build_workload_authenticator,
    config::{AppConfig, AppEnvironment, InstallConfig},
    database,
    database::{
        seed,
        seed::console::ConsoleClientSeedConfig,
        session_lock::{SessionLockGuard, acquire_startup_lock},
    },
    i18n::I18n,
    observability,
    services::AppServices,
    settings::AppRuntimeSettings,
};
use sea_orm::DatabaseConnection;
use tera::Tera;
use tracing::info;

use super::{AppResult, composition::build_services, install_guard::ensure_install_startup_guard};

/// Application builder that orchestrates the startup pipeline.
///
/// Each method consumes `self` and returns the next stage, ensuring a clear
/// sequential flow: config -> tracing -> database -> i18n/templates ->
/// runtime settings -> services -> installation -> state.
pub struct AppBuilder {
    config: AppConfig,
    environment: AppEnvironment,
    db: Option<DatabaseConnection>,
    i18n: Option<I18n>,
    tera: Option<Arc<Tera>>,
    runtime_settings: Option<Arc<AppRuntimeSettings>>,
    install_lock: Option<SessionLockGuard>,
    services: Option<Arc<AppServices>>,
    secret_sealer: Arc<identity_application::secret::SecretSealer>,
}

impl AppBuilder {
    /// Load configuration from `config/{env}.yaml` and determine the environment.
    pub fn from_config() -> AppResult<Self> {
        super::server::ensure_rustls_crypto_provider();
        let (config, environment) = AppConfig::load()?;
        // Read the key encryption keys before anything else so a missing or
        // malformed key stops startup at once.
        let secret_sealer =
            identity_infrastructure::secret::secret_sealer(config.key_encryption.key_ring()?);
        Ok(Self {
            config,
            environment,
            db: None,
            i18n: None,
            tera: None,
            runtime_settings: None,
            install_lock: None,
            services: None,
            secret_sealer,
        })
    }

    /// Initialize observability (console output, OTLP pipelines, W3C trace context and the non-blocking event/audit sink).
    pub fn init_tracing(self) -> AppResult<Self> {
        observability::init(&self.config, &self.environment)?;
        Ok(self)
    }

    /// Connect to the database and optionally run migrations and seeds.
    pub async fn connect_database(mut self) -> AppResult<Self> {
        let db = database::connect(&self.config.database).await?;
        let startup_lock = acquire_startup_lock(&self.config.database).await?;

        if self.config.database.auto_migrate {
            database::migrate(&db).await?;
        }

        seed::run_all(&db, &self.secret_sealer).await?;
        startup_lock.release().await?;
        self.db = Some(db);
        Ok(self)
    }

    /// Build I18n translations and the Tera template engine.
    pub fn init_i18n_and_templates(mut self) -> AppResult<Self> {
        let i18n = identity_infrastructure::i18n::build_i18n()?;
        if self.config.console.enabled && i18n.loader().is_none() {
            return Err(
                Error::other("console management requires both backend error locales").into(),
            );
        }
        let tera = identity_infrastructure::templates::build_tera(i18n.loader())?;
        self.i18n = Some(i18n);
        self.tera = Some(tera);
        Ok(self)
    }

    /// Load runtime settings from the database. Background settings refresh
    /// runs inside `spawn_background_workers` so it participates in graceful
    /// shutdown.
    pub async fn load_runtime_settings(mut self) -> AppResult<Self> {
        let db = self
            .db
            .as_ref()
            .ok_or_else(|| Error::other("database must be connected first"))?;

        let settings = Arc::new(
            AppRuntimeSettings::from_db(db.clone(), Arc::clone(&self.secret_sealer)).await?,
        );
        self.runtime_settings = Some(settings);
        Ok(self)
    }

    /// Construct application services (login, session, key, install).
    pub fn build_services(mut self) -> AppResult<Self> {
        let db = self
            .db
            .clone()
            .ok_or_else(|| Error::other("database must be connected first"))?;
        let settings = self
            .runtime_settings
            .as_ref()
            .ok_or_else(|| Error::other("runtime settings must be loaded first"))?;

        let workload_authenticator = build_workload_authenticator(&self.config.internal.workloads)
            .map_err(|error| Error::new(ErrorKind::InvalidInput, error))?;

        self.services = Some(Arc::new(build_services(
            db,
            settings.as_ref(),
            workload_authenticator,
            console_seed_config(&self.config)?,
        )?));
        Ok(self)
    }

    /// Make the first pseudonymization key, so telemetry carries pseudonyms
    /// from the first request on. The hourly rotation job retries later.
    pub async fn ensure_pseudonymization_key(self) -> AppResult<Self> {
        self.services
            .as_ref()
            .ok_or_else(|| Error::other("services must be built first"))?
            .key_rotation()
            .ensure_pseudonymization_key()
            .await?;
        Ok(self)
    }

    /// Attempt system installation from config.
    ///
    /// If the system is not yet installed AND the `install` config section
    /// provides `domain` + `username` + `password`, performs installation
    /// automatically. Otherwise this is a no-op (the installation API remains
    /// available for the external application).
    ///
    /// Must be called after `guard_installation`, so only the instance holding
    /// the installation lock installs. The lock is released once installed.
    pub async fn maybe_auto_install(mut self) -> AppResult<Self> {
        if self.config.install.domain.is_none()
            || self.config.install.username.is_none()
            || self.config.install.password.is_none()
        {
            return Ok(self);
        }

        let install = self
            .services
            .as_ref()
            .ok_or_else(|| Error::other("services must be built first"))?
            .install();
        if install.is_initialized() {
            return Ok(self);
        }

        info!("auto install: running from config");

        let cfg = &self.config.install;
        // The configured key decides both the key type and the algorithm it
        // signs with by default; keys that cannot sign are rejected here.
        let unsupported =
            || install_codes::error::UnsupportedAlgorithm::new(cfg.key_algorithm).into_error();
        let signing_algorithm = JwaSigningAlgorithm::primary_for_key_type(&cfg.key_algorithm)
            .ok_or_else(unsupported)?;

        let domain = install_domain(cfg, &self.config);

        install
            .install(InstallInput {
                username: cfg.username.clone().unwrap_or_default(),
                email: cfg.email.clone().unwrap_or_else(|| {
                    format!(
                        "{}@install.local",
                        cfg.username.as_deref().unwrap_or("admin")
                    )
                }),
                password: cfg.password.clone().unwrap_or_default(),
                domain,
                application_url: cfg
                    .application_url
                    .clone()
                    .unwrap_or_else(|| "https://localhost:3000".to_owned()),
                console_url: self
                    .config
                    .console
                    .validated_origin()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "https://localhost:3100".to_owned()),
                signing_algorithm: Some(signing_algorithm),
                key_algorithm: Some(cfg.key_algorithm),
            })
            .await?;

        info!("auto install: complete");
        if let Some(guard) = self.install_lock.take() {
            guard.release().await?;
        }
        Ok(self)
    }

    /// Hold the installation lock while the instance is not installed, so only
    /// one instance serves the installer.
    pub async fn guard_installation(mut self) -> AppResult<Self> {
        let settings = self
            .runtime_settings
            .as_ref()
            .ok_or_else(|| Error::other("runtime settings must be loaded first"))?;
        self.install_lock =
            ensure_install_startup_guard(&self.config.database, settings.as_ref()).await?;
        Ok(self)
    }

    /// Assemble the final `AppState` and return it together with the config.
    pub fn build(self) -> AppResult<(AppState, AppConfig)> {
        let context = Arc::new(AppContext::new(
            self.environment,
            self.config.health.checks.clone(),
        ));
        let resources = Arc::new(AppResources::new(
            self.db
                .ok_or_else(|| Error::other("database must be connected first"))?,
            self.tera
                .ok_or_else(|| Error::other("templates must be initialized first"))?,
            self.i18n
                .ok_or_else(|| Error::other("i18n must be initialized first"))?,
        ));
        let lifecycle = Arc::new(AppLifecycle::new());
        lifecycle.hold_install_lock(self.install_lock);
        let settings = self
            .runtime_settings
            .ok_or_else(|| Error::other("runtime settings must be loaded first"))?;
        let services = self
            .services
            .ok_or_else(|| Error::other("services must be built first"))?;

        let state = AppState::new(context, resources, lifecycle, settings, services);
        Ok((state, self.config))
    }
}

fn console_seed_config(config: &AppConfig) -> AppResult<Option<ConsoleClientSeedConfig>> {
    let Some(origin) = config.console.validated_origin().map_err(Error::other)? else {
        return Ok(None);
    };
    let issuer = config
        .server
        .host
        .as_deref()
        .ok_or_else(|| Error::other("console requires the configured issuer"))?;
    Ok(Some(ConsoleClientSeedConfig::new(
        &origin,
        issuer,
        &format!("{origin}/callback"),
    )?))
}

fn install_domain(cfg: &InstallConfig, config: &AppConfig) -> String {
    let from_cfg = cfg.domain.as_deref().filter(|v| !v.trim().is_empty());
    if let Some(domain) = from_cfg {
        let is_url = domain.contains("://");
        let has_dot = domain.contains('.');
        if is_url || has_dot {
            return domain.to_owned();
        }
    }
    // Fall back to server host (same behaviour as old conformance_autosetup)
    config
        .server
        .host
        .as_deref()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or("https://localhost:5150")
        .to_owned()
}
