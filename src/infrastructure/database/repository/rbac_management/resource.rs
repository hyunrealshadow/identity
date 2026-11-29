//! API resource persistence for unified RBAC management.
//!
//! A resource is an authorization boundary only. It stores no accepted-scope
//! JSON and no separate policy row; owned scope rows are the single catalog.

use identity_domain::audit::{AuditAction, AuditRecord};
use identity_domain::audit::{AuditChanges, AuditField};
use std::collections::BTreeSet;

use identity_application::rbac::{
    ApiResourceRecord, CreateResourceTransaction, RbacDuplicateKind, RbacEntityKind,
    RbacManagementRepositoryError, RbacProtectedKind, ResourceOrder, ResourceQuery,
    ResourceStateTransaction, UpdateResourceTransaction,
};
use identity_domain::{
    authorization::ManagementScope, openid_connect::API_RESOURCE, rbac::ResourceOid,
};
use sea_orm::{ConnectionTrait, DatabaseTransaction, DbBackend, Statement, TransactionTrait};
use uuid::Uuid;

use super::{
    super::oauth_resource::withdraw_resource_authorization_artifacts,
    RbacManagementRepositoryImpl,
    audit::append_semantic_audit,
    authority::recheck_authority,
    delegation,
    support::{
        Binds, Page, PageItem, SortKey, escape_like, finalize_rows, not_found, parse_scope_names,
        push_keyset_window, storage, utc, withdraw_users_affected_by_resource,
    },
};

const RESOURCE_SELECT: &str = "SELECT r.oid, r.uri, r.name, r.enabled, r.version, \
            r.created_at, r.updated_at, \
            COALESCE((SELECT jsonb_agg(s.code ORDER BY s.code) FROM \"scope\" s \
                      WHERE s.resource_id = r.oid), '[]'::jsonb) AS accepted_scopes \
     FROM resource r";

fn resource_from_row(
    row: &sea_orm::QueryResult,
) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
    Ok(ApiResourceRecord {
        oid: ResourceOid(row.try_get::<Uuid>("", "oid").map_err(storage)?),
        uri: row.try_get::<String>("", "uri").map_err(storage)?,
        name: row.try_get::<String>("", "name").map_err(storage)?,
        enabled: row.try_get::<bool>("", "enabled").map_err(storage)?,
        accepted_scopes: parse_scope_names(
            row.try_get::<serde_json::Value>("", "accepted_scopes")
                .map_err(storage)?,
        )?,
        version: row.try_get::<Uuid>("", "version").map_err(storage)?,
        created_at: utc(row
            .try_get::<chrono::DateTime<chrono::FixedOffset>>("", "created_at")
            .map_err(storage)?),
        updated_at: row
            .try_get::<Option<chrono::DateTime<chrono::FixedOffset>>>("", "updated_at")
            .map_err(storage)?
            .map(utc),
    })
}

async fn load_resource_unlocked(
    txn: &DatabaseTransaction,
    oid: ResourceOid,
) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("{RESOURCE_SELECT} WHERE r.oid = $1"),
            [Uuid::from(oid).into()],
        ))
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Resource))?;
    resource_from_row(&row)
}

async fn load_resource_locked(
    txn: &DatabaseTransaction,
    oid: ResourceOid,
) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
    let row = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            format!("{RESOURCE_SELECT} WHERE r.oid = $1 FOR UPDATE OF r"),
            [Uuid::from(oid).into()],
        ))
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Resource))?;
    resource_from_row(&row)
}

fn ensure_not_reserved(record: &ApiResourceRecord) -> Result<(), RbacManagementRepositoryError> {
    if record.uri == API_RESOURCE {
        return Err(RbacManagementRepositoryError::Protected(
            RbacProtectedKind::ReservedResource,
        ));
    }
    Ok(())
}

impl RbacManagementRepositoryImpl {
    pub(crate) async fn resource_find(
        &self,
        oid: ResourceOid,
    ) -> Result<Option<ApiResourceRecord>, RbacManagementRepositoryError> {
        let row = self
            .db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                format!("{RESOURCE_SELECT} WHERE r.oid = $1"),
                [Uuid::from(oid).into()],
            ))
            .await
            .map_err(storage)?;
        row.as_ref().map(resource_from_row).transpose()
    }

    pub(crate) async fn resource_list(
        &self,
        query: ResourceQuery,
    ) -> Result<Page<ApiResourceRecord>, RbacManagementRepositoryError> {
        let column = match query.order {
            ResourceOrder::CreatedAtAsc | ResourceOrder::CreatedAtDesc => "r.created_at",
            ResourceOrder::NameAsc | ResourceOrder::NameDesc => "r.name",
            ResourceOrder::UriAsc | ResourceOrder::UriDesc => "r.uri",
        };
        let mut binds = Binds::new();
        let mut conditions = vec!["1=1".to_owned()];
        if let Some(term) = &query.filter.query {
            let pattern = format!("%{}%", escape_like(term));
            let first = binds.push(pattern.clone());
            let second = binds.push(pattern);
            conditions.push(format!("(r.name ILIKE {first} OR r.uri ILIKE {second})"));
        }
        if let Some(enabled) = query.filter.enabled {
            conditions.push(format!("r.enabled = {}", binds.push(enabled)));
        }
        let (direction_sql, limit_placeholder) = push_keyset_window(
            column,
            "r.oid",
            &query.window,
            query.order.is_descending(),
            &mut conditions,
            &mut binds,
        )
        .map_err(storage)?;
        let where_sql = conditions.join(" AND ");
        let sql = format!(
            "{RESOURCE_SELECT} WHERE {where_sql} \
             ORDER BY {column} {direction_sql}, r.oid {direction_sql} LIMIT {limit_placeholder}"
        );
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                sql,
                binds.into_values(),
            ))
            .await
            .map_err(storage)?;
        finalize_rows(&query.window, rows, |row| {
            let item = resource_from_row(&row)?;
            let cursor = match query.order {
                ResourceOrder::CreatedAtAsc | ResourceOrder::CreatedAtDesc => {
                    SortKey::created_at_oid(item.created_at, item.oid)
                }
                ResourceOrder::NameAsc | ResourceOrder::NameDesc => {
                    SortKey::text_oid(item.name.clone(), item.oid)
                }
                ResourceOrder::UriAsc | ResourceOrder::UriDesc => {
                    SortKey::text_oid(item.uri.clone(), item.oid)
                }
            };
            Ok(PageItem { cursor, item })
        })
    }

    pub(crate) async fn resource_create(
        &self,
        command: CreateResourceTransaction,
    ) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(
            &txn,
            &command.authority,
            ManagementScope::ResourcesWrite,
            None,
        )
        .await?;
        if command.uri == API_RESOURCE {
            return Err(RbacManagementRepositoryError::Protected(
                RbacProtectedKind::ReservedResource,
            ));
        }
        let row = txn
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO resource(oid, uri, name, enabled, version, created_at) \
                 VALUES($1, $2, $3, true, gen_random_uuid(), now()) \
                 ON CONFLICT (uri) DO NOTHING RETURNING oid",
                [
                    Uuid::from(command.resource_oid).into(),
                    command.uri.into(),
                    command.name.into(),
                ],
            ))
            .await
            .map_err(storage)?;
        if row.is_none() {
            return Err(RbacManagementRepositoryError::Duplicate(
                RbacDuplicateKind::ResourceUri,
            ));
        }
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::ResourceCreate,
                Uuid::from(command.resource_oid),
            ),
        )
        .await?;
        let record = load_resource_unlocked(&txn, command.resource_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn resource_update(
        &self,
        command: UpdateResourceTransaction,
    ) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(
            &txn,
            &command.authority,
            ManagementScope::ResourcesWrite,
            None,
        )
        .await?;
        let current = load_resource_locked(&txn, command.resource_oid).await?;
        ensure_not_reserved(&current)?;
        if current.version != command.expected_version {
            return Err(RbacManagementRepositoryError::VersionConflict {
                current_version: current.version,
            });
        }
        let Some(name) = command.name else {
            return Err(RbacManagementRepositoryError::EmptyUpdate);
        };
        let mut changes = AuditChanges::new();
        changes.diff(AuditField::Name, &current.name, &name);
        txn.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE resource SET name = $2, version = gen_random_uuid(), \
              updated_at = now() WHERE oid = $1",
            [Uuid::from(command.resource_oid).into(), name.into()],
        ))
        .await
        .map_err(storage)?;
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::ResourceUpdate,
                Uuid::from(command.resource_oid),
            )
            .changes(changes),
        )
        .await?;
        let record = load_resource_unlocked(&txn, command.resource_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn resource_set_enabled(
        &self,
        command: ResourceStateTransaction,
        enabled: bool,
    ) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(
            &txn,
            &command.authority,
            ManagementScope::ResourcesWrite,
            None,
        )
        .await?;
        let current = load_resource_locked(&txn, command.resource_oid).await?;
        ensure_not_reserved(&current)?;
        if current.version != command.expected_version {
            return Err(RbacManagementRepositoryError::VersionConflict {
                current_version: current.version,
            });
        }
        if current.enabled == enabled {
            txn.commit().await.map_err(storage)?;
            return Ok(current);
        }
        if enabled {
            let rows = txn
                .query_all_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "SELECT id FROM \"scope\" WHERE resource_id = $1 AND enabled = true ORDER BY id",
                    [Uuid::from(command.resource_oid).into()],
                ))
                .await
                .map_err(storage)?;
            let scope_ids = rows
                .into_iter()
                .map(|row| row.try_get::<i64>("", "id").map_err(storage))
                .collect::<Result<BTreeSet<_>, _>>()?;
            delegation::ensure_delegable_permissions(&txn, &command.authority, &scope_ids).await?;
        }
        txn.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE resource SET enabled = $2, version = gen_random_uuid(), \
              updated_at = now() WHERE oid = $1",
            [Uuid::from(command.resource_oid).into(), enabled.into()],
        ))
        .await
        .map_err(storage)?;
        withdraw_resource_authorization_artifacts(&txn, Uuid::from(command.resource_oid))
            .await
            .map_err(storage)?;
        withdraw_users_affected_by_resource(&txn, Uuid::from(command.resource_oid)).await?;
        append_semantic_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::toggle(
                    enabled,
                    AuditAction::ResourceEnable,
                    AuditAction::ResourceDisable,
                ),
                Uuid::from(command.resource_oid),
            ),
        )
        .await?;
        let record = load_resource_unlocked(&txn, command.resource_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}
