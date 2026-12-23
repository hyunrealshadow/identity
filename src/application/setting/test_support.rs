//! An in-memory settings store for tests of the services that edit settings.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use identity_domain::{
    authorization::{ActorContext, HumanAuthenticationContext, ManagementScope, RequestId},
    client::ClientOid,
    user::UserOid,
};
use jiff::Timestamp;

use super::{
    InstanceSettingRepository, InstanceSettingRepositoryError, SettingsEditor, SettingsSnapshot,
    UpdateInstanceSettingsTransaction, runtime::RefreshableSetting,
};
use crate::{authorization::ManagementAuthority, error::AppError};

/// Starts from the default settings and records the group of each write.
#[derive(Default)]
pub(crate) struct StubSettingRepository {
    snapshot: Mutex<SettingsSnapshot>,
    recorded: Mutex<Vec<String>>,
}

impl StubSettingRepository {
    pub(crate) fn editor(self: &Arc<Self>) -> SettingsEditor {
        SettingsEditor::new(self.clone(), Arc::new(NoopRuntimeSettings))
    }

    pub(crate) fn recorded(&self) -> Vec<String> {
        self.recorded.lock().unwrap().clone()
    }
}

#[async_trait]
impl InstanceSettingRepository for StubSettingRepository {
    async fn load_snapshot(&self) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
        Ok(self.snapshot.lock().unwrap().clone())
    }

    async fn update(
        &self,
        transaction: UpdateInstanceSettingsTransaction,
    ) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
        let mut snapshot = self.snapshot.lock().unwrap();
        let prepared = (transaction.prepare)(&snapshot)?;
        *snapshot = snapshot.with_changes(&prepared.changes);
        self.recorded
            .lock()
            .unwrap()
            .push(transaction.group.into_owned());
        Ok(snapshot.clone())
    }
}

struct NoopRuntimeSettings;

#[async_trait]
impl RefreshableSetting for NoopRuntimeSettings {
    fn key(&self) -> &'static str {
        "*"
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        Ok(())
    }
}

/// A recently authenticated user holding every settings write scope.
pub(crate) fn authority() -> ManagementAuthority {
    ManagementAuthority::new(
        ActorContext::for_user(
            UserOid::generate(),
            HumanAuthenticationContext::aal2(Some(Timestamp::now())),
            RequestId::new("req-settings-test").unwrap(),
            None,
        ),
        [
            ManagementScope::ProtocolSettingsWrite,
            ManagementScope::AuthenticationSettingsWrite,
            ManagementScope::SessionSettingsWrite,
            ManagementScope::EmailSettingsWrite,
        ]
        .into_iter()
        .collect(),
        ClientOid::generate(),
    )
}
