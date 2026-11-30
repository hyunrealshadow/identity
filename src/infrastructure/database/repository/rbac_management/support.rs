//! Shared error mapping and localized-metadata codecs for RBAC management.

use identity_application::rbac::{RbacEntityKind, RbacManagementRepositoryError};
use identity_domain::rbac::LocalizedMetadata;
use sea_orm::DbErr;
use serde_json::Value as JsonValue;
use uuid::Uuid;

use super::super::localized;

pub(crate) fn storage(error: DbErr) -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::Storage(Box::new(error))
}

pub(crate) fn corrupt() -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::CorruptRecord
}

pub(crate) fn not_found(kind: RbacEntityKind) -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::NotFound(kind)
}

pub(crate) fn check_version(
    current_version: Uuid,
    expected: Uuid,
) -> Result<(), RbacManagementRepositoryError> {
    if current_version == expected {
        Ok(())
    } else {
        Err(RbacManagementRepositoryError::VersionConflict { current_version })
    }
}

pub(crate) fn parse_localized_metadata(
    names: JsonValue,
    descriptions: JsonValue,
) -> Result<LocalizedMetadata, RbacManagementRepositoryError> {
    localized::decode_metadata(names, descriptions).map_err(|_| corrupt())
}
