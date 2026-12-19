//! Transactional persistence for instance settings management.
//!
//! A write re-checks live management authority, serializes concurrent editors
//! with an advisory lock, invokes the application preparer against the live
//! snapshot, writes only changed keys, and appends the semantic audit record
//! before committing. An audit failure rolls the change back.

use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use identity_application::setting::{
    SettingsSnapshot,
    management::{
        InstanceSettingRepository, InstanceSettingRepositoryError,
        UpdateInstanceSettingsTransaction,
    },
};
use identity_domain::authorization::ManagementScope;
use sea_orm::{ConnectionTrait, DatabaseConnection, EntityTrait, TransactionTrait};
use serde_json::Value;

use super::{
    super::authorization::authority_guard::{append_guarded_audit, recheck_authority},
    rows::write_settings,
};
use crate::{
    database::{entity::setting::Entity as SettingEntity, query::advisory_transaction_lock},
    settings::{SettingRegistry, application_setting_registry},
};

/// Advisory lock serializing instance settings writes.
const INSTANCE_SETTINGS_LOCK: i64 = 7_311_927_402_118_505_231;

pub struct PgInstanceSettingRepository {
    db: DatabaseConnection,
    registry: Arc<SettingRegistry>,
}

impl PgInstanceSettingRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection, registry: Arc<SettingRegistry>) -> Self {
        Self { db, registry }
    }

    #[must_use]
    pub fn with_application_registry(db: DatabaseConnection) -> Self {
        Self::new(db, Arc::new(application_setting_registry()))
    }
}

fn storage(
    error: impl std::error::Error + Send + Sync + 'static,
) -> InstanceSettingRepositoryError {
    InstanceSettingRepositoryError::Storage(Box::new(error))
}

async fn load_raw_and_snapshot<C: ConnectionTrait>(
    db: &C,
    registry: &SettingRegistry,
) -> Result<(HashMap<String, Value>, SettingsSnapshot), InstanceSettingRepositoryError> {
    let rows = SettingEntity::find().all(db).await.map_err(storage)?;
    let oids = rows
        .iter()
        .map(|row| (row.key.clone(), row.oid))
        .collect::<HashMap<_, _>>();
    let raw: HashMap<_, _> = rows.into_iter().map(|row| (row.key, row.value)).collect();
    let snapshot = registry
        .resolve_snapshot(&raw)
        .map_err(storage)?
        .with_row_oids(oids);
    Ok((raw, snapshot))
}

#[async_trait]
impl InstanceSettingRepository for PgInstanceSettingRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_instance_settings"))]
    async fn load_snapshot(&self) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
        Ok(load_raw_and_snapshot(&self.db, &self.registry).await?.1)
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "update_instance_settings", setting.group = transaction.group.as_str()))]
    async fn update(
        &self,
        transaction: UpdateInstanceSettingsTransaction,
    ) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
        let UpdateInstanceSettingsTransaction {
            authority,
            group: _,
            prepare,
        } = transaction;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::SettingsWrite, None).await?;
        txn.execute(&advisory_transaction_lock(INSTANCE_SETTINGS_LOCK))
            .await
            .map_err(storage)?;

        let (mut raw, current) = load_raw_and_snapshot(&txn, &self.registry).await?;
        let prepared = prepare(&current)?;
        let changes = prepared.changes.filter_unchanged(&raw);
        let next = if changes.is_empty() {
            current
        } else {
            for (key, value) in changes.entries() {
                raw.insert(key.clone(), value.clone());
            }
            let oids = current.with_changes(&changes).row_oids().clone();
            self.registry
                .resolve_snapshot(&raw)
                .map_err(storage)?
                .with_row_oids(oids)
        };
        write_settings(&txn, changes).await.map_err(storage)?;

        append_guarded_audit(&txn, &authority, prepared.audit_record).await?;
        txn.commit().await.map_err(storage)?;
        Ok(next)
    }
}
