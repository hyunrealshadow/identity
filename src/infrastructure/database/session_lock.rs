//! PostgreSQL session advisory locks that coordinate starting instances.

use std::time::Duration;

use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbErr,
    sea_query::{Alias, Func, Query},
};

use crate::config::DatabaseConfig;

const INSTALL_LOCK: i64 = 841_463_791_178_241_511;
const STARTUP_LOCK: i64 = 841_463_791_178_241_512;

/// Holds a dedicated single-connection database session owning an advisory
/// lock until dropped, so pooled queries cannot release or lose the lock.
pub struct SessionLockGuard {
    connection: DatabaseConnection,
}

impl SessionLockGuard {
    /// Release the lock now; the server frees it with the session.
    pub async fn release(self) -> Result<(), DbErr> {
        self.connection.close().await
    }
}

impl std::fmt::Debug for SessionLockGuard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionLockGuard")
            .finish_non_exhaustive()
    }
}

/// The lock of the one instance that serves the installer, if it is free.
pub async fn try_acquire_install_lock(
    config: &DatabaseConfig,
) -> Result<Option<SessionLockGuard>, DbErr> {
    let connection = dedicated_connection(config).await?;
    let statement = Query::select()
        .expr_as(
            Func::cust("pg_try_advisory_lock").arg(INSTALL_LOCK),
            Alias::new("acquired"),
        )
        .to_owned();

    let acquired = match connection.query_one(&statement).await {
        Ok(Some(row)) => row.try_get::<bool>("", "acquired")?,
        Ok(None) => false,
        Err(error) => {
            let _ = connection.close().await;
            return Err(error);
        }
    };

    if acquired {
        Ok(Some(SessionLockGuard { connection }))
    } else {
        let _ = connection.close().await;
        Ok(None)
    }
}

/// Wait for the lock under which migrations and seeds run, so instances that
/// start together apply them one after another.
pub async fn acquire_startup_lock(config: &DatabaseConfig) -> Result<SessionLockGuard, DbErr> {
    let connection = dedicated_connection(config).await?;
    let statement = Query::select()
        .expr(Func::cust("pg_advisory_lock").arg(STARTUP_LOCK))
        .to_owned();
    match connection.execute(&statement).await {
        Ok(_) => Ok(SessionLockGuard { connection }),
        Err(error) => {
            let _ = connection.close().await;
            Err(error)
        }
    }
}

async fn dedicated_connection(config: &DatabaseConfig) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(config.uri.clone());
    options.sqlx_logging(config.enable_logging);
    options.connect_timeout(Duration::from_millis(config.connect_timeout));
    // The session owns the lock: it must outlive idle and lifetime limits.
    options.idle_timeout(None::<Duration>);
    options.max_lifetime(None::<Duration>);
    options.min_connections(1);
    options.max_connections(1);
    Database::connect(options).await
}
