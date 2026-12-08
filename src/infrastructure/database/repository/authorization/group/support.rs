//! Shared error mapping and localized-metadata codecs for group management.

use identity_domain::authorization::{GroupEntityKind, GroupRepositoryError, LocalizedText};
use sea_orm::DbErr;
use serde_json::Value as JsonValue;

use super::super::super::localized;

pub(crate) fn storage(error: DbErr) -> GroupRepositoryError {
    GroupRepositoryError::Storage(Box::new(error))
}

pub(crate) fn corrupt() -> GroupRepositoryError {
    GroupRepositoryError::CorruptRecord
}

pub(crate) fn not_found(kind: GroupEntityKind) -> GroupRepositoryError {
    GroupRepositoryError::NotFound(kind)
}

pub(crate) fn parse_localized(
    value: JsonValue,
) -> Result<Vec<LocalizedText>, GroupRepositoryError> {
    localized::decode_text(value).map_err(|_| corrupt())
}
