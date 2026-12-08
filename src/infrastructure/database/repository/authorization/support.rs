//! Shared error mapping and localized-metadata codecs for authorization management.

use identity_domain::authorization::{
    AuthorizationEntityKind, AuthorizationRepositoryError, LocalizedMetadata,
};
use sea_orm::DbErr;
use serde_json::Value as JsonValue;
use uuid::Uuid;

use super::super::localized;

pub(crate) fn storage(error: DbErr) -> AuthorizationRepositoryError {
    AuthorizationRepositoryError::Storage(Box::new(error))
}

pub(crate) fn corrupt() -> AuthorizationRepositoryError {
    AuthorizationRepositoryError::CorruptRecord
}

pub(crate) fn not_found(kind: AuthorizationEntityKind) -> AuthorizationRepositoryError {
    AuthorizationRepositoryError::NotFound(kind)
}

pub(crate) fn check_version(
    current_version: Uuid,
    expected: Uuid,
) -> Result<(), AuthorizationRepositoryError> {
    if current_version == expected {
        Ok(())
    } else {
        Err(AuthorizationRepositoryError::VersionConflict { current_version })
    }
}

pub(crate) fn parse_localized_metadata(
    names: JsonValue,
    descriptions: JsonValue,
) -> Result<LocalizedMetadata, AuthorizationRepositoryError> {
    localized::decode_metadata(names, descriptions).map_err(|_| corrupt())
}
