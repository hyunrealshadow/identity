use std::borrow::Cow;

use async_trait::async_trait;
use identity_domain::{audit::AuditRecord, authorization::ManagementScope};
use thiserror::Error;
use uuid::Uuid;

use super::{SettingChanges, SettingGroup, SettingsSnapshot};
use crate::{
    authorization::{ManagementAuthority, ManagementAuthorizationError},
    error::{
        AppError,
        codes::{authorization, instance},
    },
};

/// Validated settings changes together with the semantic audit record prepared
/// inside the write transaction.
pub struct PreparedInstanceSettingUpdate {
    pub changes: SettingChanges,
    pub audit_record: AuditRecord,
}

pub type InstanceSettingUpdatePreparer = Box<
    dyn FnOnce(
            &SettingsSnapshot,
        ) -> Result<PreparedInstanceSettingUpdate, InstanceSettingRepositoryError>
        + Send,
>;

/// A transactional write of one [`SettingGroup`].
///
/// The repository checks that `authority` still holds `write_scope`, reads the
/// current snapshot inside the transaction lock and invokes `prepare` to check
/// the optimistic-lock `version`, derive `changes`, and build the semantic
/// `audit_record`.
pub struct UpdateInstanceSettingsTransaction {
    pub authority: ManagementAuthority,
    pub group: Cow<'static, str>,
    pub write_scope: ManagementScope,
    pub prepare: InstanceSettingUpdatePreparer,
}

impl UpdateInstanceSettingsTransaction {
    /// `build` derives the changes from the settings read in the transaction.
    #[must_use]
    pub fn for_group<G, B>(
        authority: ManagementAuthority,
        group: G,
        expected_version: Uuid,
        build: B,
    ) -> Self
    where
        G: SettingGroup,
        B: FnOnce(&SettingsSnapshot) -> Result<SettingChanges, AppError> + Send + 'static,
    {
        Self {
            authority,
            group: group.name(),
            write_scope: group.write_scope(),
            prepare: Box::new(move |current| {
                let current_version = group.version(current);
                if current_version != expected_version {
                    return Err(InstanceSettingRepositoryError::VersionConflict {
                        current_version,
                    });
                }
                let changes = build(current).map_err(InstanceSettingRepositoryError::Invalid)?;
                let audit_record = group.audit_record(current, &current.with_changes(&changes));
                Ok(PreparedInstanceSettingUpdate {
                    changes,
                    audit_record,
                })
            }),
        }
    }
}

#[derive(Debug, Error)]
pub enum InstanceSettingRepositoryError {
    #[error("instance settings storage failed")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("management authorization failed")]
    Authorization(#[source] ManagementAuthorizationError),
    #[error("security audit write failed")]
    AuditFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("no recoverable authorization administrator would remain")]
    LastRecoverableAdministrator,
    #[error("settings group version conflict")]
    VersionConflict { current_version: Uuid },
    #[error("invalid settings change")]
    Invalid(#[source] AppError),
}

#[async_trait]
pub trait InstanceSettingRepository: Send + Sync {
    /// Reads the stored settings directly, not through the runtime snapshot,
    /// so an editor sees the version a write will compare against.
    async fn load_snapshot(&self) -> Result<SettingsSnapshot, InstanceSettingRepositoryError>;

    async fn update(
        &self,
        transaction: UpdateInstanceSettingsTransaction,
    ) -> Result<SettingsSnapshot, InstanceSettingRepositoryError>;
}

pub(super) fn map_repository_error(error: InstanceSettingRepositoryError) -> AppError {
    use InstanceSettingRepositoryError as Error;
    match error {
        error @ Error::Storage(_) => instance::error::StorageFailed.with_source(error),
        Error::Authorization(source) => AppError::from(source),
        error @ Error::AuditFailed(_) => authorization::error::AuditWriteFailed.with_source(error),
        Error::LastRecoverableAdministrator => authorization::error::LastOwnerProtected.into(),
        Error::VersionConflict { current_version } => instance::error::VersionConflict::new()
            .current_version(current_version)
            .with_field("expected_version"),
        Error::Invalid(error) => error,
    }
}
