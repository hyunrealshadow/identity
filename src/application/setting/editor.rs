use std::sync::Arc;

use uuid::Uuid;

use super::{
    InstanceSettingRepository, SettingChanges, SettingGroup, SettingsSnapshot,
    UpdateInstanceSettingsTransaction, repository::map_repository_error,
    runtime::RefreshableSetting,
};
use crate::{
    authorization::ManagementAuthority,
    error::{AppError, codes::instance},
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink, error_outcome},
};

/// Reads the stored settings and writes one [`SettingGroup`] at a time.
///
/// The entry guard established the management scope when the request started.
/// The repository re-checks live authority, compares the version and appends
/// the semantic audit record inside the write transaction.
#[derive(Clone)]
pub struct SettingsEditor {
    repository: Arc<dyn InstanceSettingRepository>,
    runtime: Arc<dyn RefreshableSetting>,
    events: Arc<dyn EventSink>,
}

impl SettingsEditor {
    #[must_use]
    pub fn new(
        repository: Arc<dyn InstanceSettingRepository>,
        runtime: Arc<dyn RefreshableSetting>,
    ) -> Self {
        Self {
            repository,
            runtime,
            events: Arc::new(NoopEventSink),
        }
    }

    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    pub(crate) fn events(&self) -> &dyn EventSink {
        self.events.as_ref()
    }

    /// The settings as stored, not as this instance last loaded them.
    pub async fn load(&self) -> Result<SettingsSnapshot, AppError> {
        self.repository
            .load_snapshot()
            .await
            .map_err(map_repository_error)
    }

    /// Writes `group` if it still has `expected_version`, and returns the
    /// settings stored afterwards. `prepare` checks the submitted values and
    /// returns what derives the changes from the settings read in the write
    /// transaction. Success and failure are both reported as an event.
    pub async fn update<G, P, B>(
        &self,
        authority: &ManagementAuthority,
        group: G,
        expected_version: Uuid,
        client_mutation_id: Option<&str>,
        prepare: P,
    ) -> Result<SettingsSnapshot, AppError>
    where
        G: SettingGroup,
        P: FnOnce() -> Result<B, AppError>,
        B: FnOnce(&SettingsSnapshot) -> Result<SettingChanges, AppError> + Send + 'static,
    {
        let transaction = validate_client_mutation_id(client_mutation_id)
            .and_then(|()| prepare())
            .map(|build| {
                UpdateInstanceSettingsTransaction::for_group(
                    authority.clone(),
                    group,
                    expected_version,
                    build,
                )
            });
        let result = match transaction {
            Ok(transaction) => self.write(transaction).await,
            Err(error) => Err(error),
        };
        self.emit(group, &result);
        result
    }

    async fn write(
        &self,
        transaction: UpdateInstanceSettingsTransaction,
    ) -> Result<SettingsSnapshot, AppError> {
        let snapshot = self
            .repository
            .update(transaction)
            .await
            .map_err(map_repository_error)?;
        // Apply the change on this instance now; others pick it up on their
        // next refresh. The write itself has already committed.
        if let Err(error) = self.runtime.refresh_value().await {
            tracing::warn!(error = %error, "failed to refresh settings after update");
        }
        Ok(snapshot)
    }

    fn emit<G: SettingGroup>(&self, group: G, result: &Result<SettingsSnapshot, AppError>) {
        let mut event = BusinessEvent::business(group.audit_action().into())
            .attribute("group", EventValue::Text(group.name().into_owned()));
        match result {
            Ok(_) => event = event.outcome("success"),
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
    }
}

fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        instance::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}
