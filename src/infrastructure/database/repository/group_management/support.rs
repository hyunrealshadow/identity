//! Shared error mapping and localized-metadata codecs for group management.

use identity_application::rbac::{GroupEntityKind, GroupManagementRepositoryError};
use identity_domain::rbac::LocalizedText;
use sea_orm::DbErr;
use serde_json::Value as JsonValue;

use super::super::localized;

pub(crate) fn storage(error: DbErr) -> GroupManagementRepositoryError {
    GroupManagementRepositoryError::Storage(Box::new(error))
}

pub(crate) fn corrupt() -> GroupManagementRepositoryError {
    GroupManagementRepositoryError::CorruptRecord
}

pub(crate) fn not_found(kind: GroupEntityKind) -> GroupManagementRepositoryError {
    GroupManagementRepositoryError::NotFound(kind)
}

pub(crate) fn parse_localized(
    value: JsonValue,
) -> Result<Vec<LocalizedText>, GroupManagementRepositoryError> {
    localized::decode_text(value).map_err(|_| corrupt())
}
