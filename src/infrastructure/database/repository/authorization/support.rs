//! Shared error mapping and localized-metadata codecs for authorization management.

use identity_domain::authorization::{
    AuthorizationEntityKind, AuthorizationRepositoryError, LocalizedMetadata, ResourceOid,
};
use sea_orm::{
    ColumnTrait, DbErr, EntityTrait, QueryFilter, QuerySelect, QueryTrait,
    sea_query::SelectStatement,
};
use serde_json::Value as JsonValue;
use uuid::Uuid;

use super::super::localized;
use crate::database::entity::resource;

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

/// The `id` of the resource `oid`, as a subquery.
pub(crate) fn resource_id_of(oid: ResourceOid) -> SelectStatement {
    resource::Entity::find()
        .select_only()
        .column(resource::Column::Id)
        .filter(resource::Column::Oid.eq(oid.as_uuid()))
        .into_query()
}
