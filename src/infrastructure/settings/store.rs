use std::{
    any::TypeId,
    collections::{HashMap, HashSet},
    sync::Arc,
};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use identity_application::{
    error::AppError,
    observability::{BusinessEvent, EventValue, event_sink},
    setting::{Setting, SettingSection, runtime::RefreshableSetting},
};
use sea_orm::{ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter};
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::warn;

use super::registry::{LiveSettingSlot, SettingRegistry};
use crate::database::entity::setting::{self, Column as SettingColumn, Entity as SettingEntity};

/// Lookback window subtracted from the highest seen row timestamp when polling
/// incrementally, absorbing minor clock skew and concurrent commit ordering.
const INCREMENTAL_OVERLAP: Duration = Duration::seconds(10);

/// Perform a full table reconcile after this many incremental ticks so manual
/// deletions or larger clock skew are still picked up.
const FULL_RECONCILE_EVERY: u32 = 12;

#[derive(Default)]
struct SyncState {
    raw: HashMap<String, Value>,
    watermark: Option<DateTime<Utc>>,
    key_timestamps: HashMap<String, DateTime<Utc>>,
    incremental_rounds_since_full: u32,
}

/// Live typed [`Setting<T>`] handles backed by incremental PostgreSQL synchronization.
pub struct SettingsStore {
    db: DatabaseConnection,
    registry: Arc<SettingRegistry>,
    slots: HashMap<TypeId, Box<dyn LiveSettingSlot>>,
    sync_state: Mutex<SyncState>,
}

impl SettingsStore {
    pub async fn new(
        db: DatabaseConnection,
        registry: impl Into<Arc<SettingRegistry>>,
    ) -> Result<Self, AppError> {
        let registry = registry.into();
        let rows = SettingEntity::find()
            .all(&db)
            .await
            .map_err(AppError::internal)?;
        let indexed = index_rows(rows);
        let (effective, slots) = registry.create_slots(&indexed.raw)?;
        Ok(Self {
            db,
            registry,
            slots,
            sync_state: Mutex::new(SyncState {
                raw: effective,
                watermark: indexed.watermark,
                key_timestamps: indexed.key_timestamps,
                incremental_rounds_since_full: 0,
            }),
        })
    }

    /// Returns a lock-free live handle to setting section `T`.
    ///
    /// # Panics
    ///
    /// Panics if `T` was not registered in this store's [`SettingRegistry`].
    #[must_use]
    pub fn setting<T: SettingSection>(&self) -> Setting<T> {
        let slot = self
            .slots
            .get(&TypeId::of::<T>())
            .unwrap_or_else(|| panic!("setting section `{}` is not registered", T::PREFIX));
        SettingRegistry::downcast_setting::<T>(slot.as_ref())
    }

    pub async fn refresh(&self) -> Result<(), AppError> {
        let mut state = self.sync_state.lock().await;
        if let Some(watermark) = state.watermark
            && state.incremental_rounds_since_full < FULL_RECONCILE_EVERY
        {
            self.refresh_incremental_locked(&mut state, watermark).await
        } else {
            self.refresh_full_locked(&mut state).await
        }
    }

    pub async fn refresh_full(&self) -> Result<(), AppError> {
        let mut state = self.sync_state.lock().await;
        self.refresh_full_locked(&mut state).await
    }

    async fn refresh_incremental_locked(
        &self,
        state: &mut SyncState,
        watermark: DateTime<Utc>,
    ) -> Result<(), AppError> {
        let since = (watermark - INCREMENTAL_OVERLAP).fixed_offset();
        let rows = SettingEntity::find()
            .filter(
                Condition::any()
                    .add(SettingColumn::UpdatedAt.gte(since))
                    .add(
                        Condition::all()
                            .add(SettingColumn::UpdatedAt.is_null())
                            .add(SettingColumn::CreatedAt.gte(since)),
                    ),
            )
            .all(&self.db)
            .await
            .map_err(AppError::internal)?;
        state.incremental_rounds_since_full += 1;
        if rows.is_empty() {
            return Ok(());
        }

        let mut updates: HashMap<String, (DateTime<Utc>, Value)> = HashMap::new();
        let mut max_ts = watermark;
        for row in rows {
            let ts = effective_timestamp(&row);
            if ts > max_ts {
                max_ts = ts;
            }
            if state.key_timestamps.get(&row.key) == Some(&ts)
                && state.raw.get(&row.key) == Some(&row.value)
            {
                continue;
            }
            updates.insert(row.key, (ts, row.value));
        }

        if max_ts > watermark {
            state.watermark = Some(max_ts);
        }
        if updates.is_empty() {
            return Ok(());
        }

        let dirty_keys: HashSet<&str> = updates.keys().map(String::as_str).collect();
        self.reload_sections(&mut state.raw, |section, raw| {
            if !section
                .keys
                .iter()
                .any(|key| dirty_keys.contains(key.as_str()))
            {
                return None;
            }
            let candidate: HashMap<String, Value> = section
                .defaults
                .iter()
                .map(|(key, default_json)| {
                    let value = updates
                        .get(key)
                        .map(|(_, value)| value)
                        .or_else(|| raw.get(key))
                        .unwrap_or(default_json)
                        .clone();
                    (key.clone(), value)
                })
                .collect();
            Some(candidate)
        });

        for (key, (ts, value)) in updates {
            if state.raw.get(&key) == Some(&value) {
                state.key_timestamps.insert(key, ts);
            }
        }
        Ok(())
    }

    async fn refresh_full_locked(&self, state: &mut SyncState) -> Result<(), AppError> {
        let rows = SettingEntity::find()
            .all(&self.db)
            .await
            .map_err(AppError::internal)?;
        state.incremental_rounds_since_full = 0;
        let indexed = index_rows(rows);
        state.watermark = indexed.watermark;
        state.key_timestamps = indexed.key_timestamps;

        self.reload_sections(&mut state.raw, |section, _| {
            Some(section.effective_raw(&indexed.raw))
        });
        Ok(())
    }

    fn reload_sections(
        &self,
        raw: &mut HashMap<String, Value>,
        mut candidate_for: impl FnMut(
            &super::registry::SectionBinding,
            &HashMap<String, Value>,
        ) -> Option<HashMap<String, Value>>,
    ) {
        for section in self.registry.sections() {
            let Some(candidate) = candidate_for(section, raw) else {
                continue;
            };
            let unchanged = candidate
                .iter()
                .all(|(key, value)| raw.get(key) == Some(value));
            if unchanged {
                continue;
            }
            match self.slots[&section.type_id].reload(&candidate) {
                Ok(_) => {
                    for (key, value) in candidate {
                        if raw.get(&key) != Some(&value) {
                            emit_changed_key(&key);
                            raw.insert(key, value);
                        }
                    }
                }
                Err(error) => {
                    warn!(
                        section = section.prefix,
                        error = %error,
                        "failed to refresh setting section"
                    );
                }
            }
        }
    }
}

struct IndexedRows {
    raw: HashMap<String, Value>,
    key_timestamps: HashMap<String, DateTime<Utc>>,
    watermark: Option<DateTime<Utc>>,
}

fn effective_timestamp(row: &setting::Model) -> DateTime<Utc> {
    row.updated_at.unwrap_or(row.created_at).with_timezone(&Utc)
}

fn index_rows(rows: Vec<setting::Model>) -> IndexedRows {
    let mut raw = HashMap::with_capacity(rows.len());
    let mut key_timestamps = HashMap::with_capacity(rows.len());
    let mut watermark: Option<DateTime<Utc>> = None;
    for row in rows {
        let ts = effective_timestamp(&row);
        watermark = Some(match watermark {
            Some(current) if current >= ts => current,
            _ => ts,
        });
        key_timestamps.insert(row.key.clone(), ts);
        raw.insert(row.key, row.value);
    }
    IndexedRows {
        raw,
        key_timestamps,
        watermark,
    }
}

fn emit_changed_key(key: &str) {
    event_sink().emit(
        BusinessEvent::business("configuration.changed")
            .outcome("applied")
            .attribute("setting_key", EventValue::Text(key.to_owned())),
    );
}

#[async_trait]
impl RefreshableSetting for SettingsStore {
    fn key(&self) -> &'static str {
        "settings"
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        self.refresh().await
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use identity_application::setting::{
        AppSettings, DeviceAuthorizationSettings, OpenIdConnectSettings,
    };
    use sea_orm::{DatabaseBackend, MockDatabase};
    use serde_json::{Value, json, to_value};
    use uuid::Uuid;

    use super::*;
    use crate::database::entity::setting;

    fn row_at(id: i32, key: &str, value: Value) -> setting::Model {
        setting::Model {
            id,
            oid: Uuid::new_v4(),
            key: key.to_owned(),
            value,
            created_at: Utc::now().into(),
            updated_at: None,
        }
    }

    #[tokio::test]
    async fn options_refresh_independently_and_keep_last_valid_section_on_error() {
        let registry = SettingRegistry::default()
            .register::<AppSettings>()
            .register::<OpenIdConnectSettings>();
        let initial = vec![
            row_at(1, "app.domain", json!(null)),
            row_at(2, "app.login_domain", json!(null)),
            row_at(
                3,
                "openid_connect.dynamic_registration.enabled",
                json!(false),
            ),
            row_at(
                4,
                "openid_connect.device_authorization",
                to_value(DeviceAuthorizationSettings::default()).unwrap(),
            ),
        ];
        let mut updated = initial.clone();
        updated[1].value = json!("https://login.example");
        // Whole OpenIdConnectSettings fails validation when polling interval is 0.
        updated[2].value = json!(true);
        updated[3].value = json!({
            "request_ttl_seconds": 0,
            "polling_interval_seconds": 5
        });
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([initial])
            .append_query_results([updated])
            .into_connection();

        let store = SettingsStore::new(db, registry).await.unwrap();
        let app = store.setting::<AppSettings>();
        let oidc = store.setting::<OpenIdConnectSettings>();
        let initial_oidc = oidc.current();

        store.refresh().await.unwrap();

        assert_eq!(
            app.current().login_domain.as_deref(),
            Some("https://login.example")
        );
        assert!(Arc::ptr_eq(&initial_oidc, &oidc.current()));
        assert_eq!(
            oidc.current().device_authorization,
            DeviceAuthorizationSettings::default()
        );
    }

    #[tokio::test]
    async fn incremental_refresh_queries_by_timestamp_and_skips_empty_result() {
        let registry = SettingRegistry::default().register::<AppSettings>();
        let mut first = row_at(1, "app.domain", json!("https://issuer.example"));
        let ts = Utc::now().fixed_offset();
        first.updated_at = Some(ts);

        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([vec![first]])
            .append_query_results([Vec::<setting::Model>::new()])
            .into_connection();

        let store = SettingsStore::new(db.clone(), registry).await.unwrap();
        let app = store.setting::<AppSettings>();
        let before = app.current();
        store.refresh().await.unwrap();
        let after = app.current();

        assert!(Arc::ptr_eq(&before, &after));
        let log = db.into_transaction_log();
        assert_eq!(log.len(), 2);
        let incremental_sql = format!("{:?}", log[1]);
        assert!(
            incremental_sql.contains("updated_at") && incremental_sql.contains(">="),
            "{incremental_sql}"
        );
        assert!(incremental_sql.contains("created_at"), "{incremental_sql}");
    }

    #[tokio::test]
    async fn periodic_full_reconcile_reverts_deleted_rows_to_defaults() {
        let registry = SettingRegistry::default().register::<AppSettings>();
        let initial = row_at(1, "app.domain", json!("https://issuer.example"));

        let mut builder =
            MockDatabase::new(DatabaseBackend::Postgres).append_query_results([vec![initial]]);
        for _ in 0..FULL_RECONCILE_EVERY {
            builder = builder.append_query_results([Vec::<setting::Model>::new()]);
        }
        let db = builder
            .append_query_results([Vec::<setting::Model>::new()])
            .into_connection();

        let store = SettingsStore::new(db, registry).await.unwrap();
        let app = store.setting::<AppSettings>();
        assert_eq!(
            app.current().domain.as_deref(),
            Some("https://issuer.example")
        );

        for _ in 0..FULL_RECONCILE_EVERY {
            store.refresh().await.unwrap();
        }
        assert_eq!(
            app.current().domain.as_deref(),
            Some("https://issuer.example")
        );

        store.refresh().await.unwrap();
        assert_eq!(app.current().domain, None);
    }
}
