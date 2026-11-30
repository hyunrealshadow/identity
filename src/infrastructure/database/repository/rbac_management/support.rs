//! Shared SQL, mapping and keyset helpers for unified RBAC management.

use identity_application::rbac::{RbacEntityKind, RbacManagementRepositoryError};
use identity_domain::{rbac::LocalizedMetadata, user::UserOid};
use sea_orm::{ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, Statement};
use serde_json::Value as JsonValue;
use uuid::Uuid;

pub(crate) use super::super::sql_support::{
    Binds, escape_like, finalize_rows, page_flags, push_keyset_window, utc,
};
pub(crate) use identity_domain::pagination::{
    Page, PageDirection, PageItem, SortKey, VersionedPage,
};

use super::super::{
    authorization_lifecycle,
    localized::{self, LocalizedJsonError},
};

pub(crate) fn storage(error: DbErr) -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::Storage(Box::new(error))
}

pub(crate) fn corrupt() -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::CorruptRecord
}

pub(crate) fn not_found(kind: RbacEntityKind) -> RbacManagementRepositoryError {
    RbacManagementRepositoryError::NotFound(kind)
}

pub(crate) async fn user_id_by_oid<C: ConnectionTrait>(
    db: &C,
    oid: UserOid,
) -> Result<Option<i64>, RbacManagementRepositoryError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT id FROM \"user\" WHERE oid = $1",
            [Uuid::from(oid).into()],
        ))
        .await
        .map_err(storage)?;
    match row {
        Some(row) => row.try_get::<i64>("", "id").map(Some).map_err(storage),
        None => Ok(None),
    }
}

pub(crate) fn parse_scope_names(
    value: JsonValue,
) -> Result<Vec<String>, RbacManagementRepositoryError> {
    let values = value.as_array().ok_or_else(corrupt)?;
    values
        .iter()
        .map(|value| value.as_str().map(str::to_owned).ok_or_else(corrupt))
        .collect()
}

fn localized_error(_error: LocalizedJsonError) -> RbacManagementRepositoryError {
    corrupt()
}

pub(crate) fn parse_localized_metadata(
    names: JsonValue,
    descriptions: JsonValue,
) -> Result<LocalizedMetadata, RbacManagementRepositoryError> {
    localized::decode_metadata(names, descriptions).map_err(localized_error)
}

/// `(names, descriptions, scalar name, scalar description)`.
pub(crate) fn metadata_json(metadata: &LocalizedMetadata) -> (JsonValue, JsonValue) {
    localized::encode_metadata(metadata)
}

/// Permanently withdraw users whose effective authority includes a scope.
///
/// Scope enable/disable is a real authority change. The row's UUID version and
/// the durable withdrawal marker prevent an enable/disable/enable cycle from
/// reviving an older credential.
pub(crate) async fn withdraw_users_affected_by_scope(
    txn: &DatabaseTransaction,
    scope_id: i64,
) -> Result<(), RbacManagementRepositoryError> {
    let rows = txn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r#"
SELECT user_id FROM (
    SELECT binding.user_id
    FROM user_role binding
    JOIN role_permission relation ON relation.role_id = binding.role_id
    WHERE binding.enabled = true
      AND binding.revoked_at IS NULL
      AND relation.scope_id = $1
    UNION
    SELECT membership.user_id
    FROM group_membership membership
    JOIN user_group group_row
      ON group_row.id = membership.group_id
     AND group_row.enabled = true
     AND group_row.deleted_at IS NULL
    JOIN group_role group_relation
      ON group_relation.group_id = group_row.id
     AND group_relation.enabled = true
     AND group_relation.revoked_at IS NULL
    JOIN role_permission relation ON relation.role_id = group_relation.role_id
    WHERE membership.enabled = true
      AND membership.revoked_at IS NULL
      AND relation.scope_id = $1
) affected
ORDER BY user_id
"#,
            [scope_id.into()],
        ))
        .await
        .map_err(storage)?;
    for row in rows {
        let user_id = row.try_get::<i64>("", "user_id").map_err(storage)?;
        authorization_lifecycle::withdraw_user_authority_in_txn(txn, user_id)
            .await
            .map_err(storage)?;
    }
    Ok(())
}

/// Permanently withdraw users whose effective authority includes any scope of a
/// resource. Used for resource enable/disable.
pub(crate) async fn withdraw_users_affected_by_resource(
    txn: &DatabaseTransaction,
    resource_oid: Uuid,
) -> Result<(), RbacManagementRepositoryError> {
    let rows = txn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r#"
SELECT user_id FROM (
    SELECT binding.user_id
    FROM user_role binding
    JOIN role_permission relation ON relation.role_id = binding.role_id
    JOIN scope scope_row ON scope_row.id = relation.scope_id
    WHERE binding.enabled = true
      AND binding.revoked_at IS NULL
      AND scope_row.resource_id = $1
    UNION
    SELECT membership.user_id
    FROM group_membership membership
    JOIN user_group group_row
      ON group_row.id = membership.group_id
     AND group_row.enabled = true
     AND group_row.deleted_at IS NULL
    JOIN group_role group_relation
      ON group_relation.group_id = group_row.id
     AND group_relation.enabled = true
     AND group_relation.revoked_at IS NULL
    JOIN role_permission relation ON relation.role_id = group_relation.role_id
    JOIN scope scope_row ON scope_row.id = relation.scope_id
    WHERE membership.enabled = true
      AND membership.revoked_at IS NULL
      AND scope_row.resource_id = $1
) affected
ORDER BY user_id
"#,
            [resource_oid.into()],
        ))
        .await
        .map_err(storage)?;
    for row in rows {
        let user_id = row.try_get::<i64>("", "user_id").map_err(storage)?;
        authorization_lifecycle::withdraw_user_authority_in_txn(txn, user_id)
            .await
            .map_err(storage)?;
    }
    Ok(())
}
