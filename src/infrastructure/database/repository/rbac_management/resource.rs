//! API resource persistence for unified RBAC management.
//!
//! A resource is an authorization boundary only. It stores no accepted-scope
//! JSON and no separate policy row; owned scope rows are the single catalog.

use std::collections::HashMap;

use identity_application::rbac::{
    ApiResourceRecord, CreateResourceTransaction, RbacDuplicateKind, RbacEntityKind,
    RbacManagementRepositoryError, RbacProtectedKind, ResourceOrder, ResourceQuery,
    ResourceStateTransaction, UpdateResourceTransaction,
};
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::ManagementScope,
    openid_connect::API_RESOURCE,
    pagination::{Page, PageItem, SortKey},
    rbac::ResourceOid,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
    sea_query::{Expr, OnConflict},
};
use uuid::Uuid;

use super::{
    super::oauth_resource::withdraw_resource_authorization_artifacts,
    RbacManagementRepositoryImpl, delegation,
    support::{check_version, corrupt, not_found, storage},
};
use crate::database::{
    entity::{resource, scope},
    repository::{
        authorization_lifecycle::{AuthorityChange, withdraw_affected_users_in_txn},
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        management_authority::{append_guarded_audit, recheck_authority},
        sql_support::{contains_text, utc},
    },
};

/// Project resource rows with the codes of the scopes each one owns, loaded in
/// one query. Order follows `models`.
async fn to_records<C: ConnectionTrait>(
    db: &C,
    models: Vec<resource::Model>,
) -> Result<Vec<ApiResourceRecord>, RbacManagementRepositoryError> {
    let mut scopes: HashMap<Uuid, Vec<String>> = HashMap::new();
    if !models.is_empty() {
        let rows = scope::Entity::find()
            .select_only()
            .columns([scope::Column::ResourceId, scope::Column::Code])
            .filter(scope::Column::ResourceId.is_in(models.iter().map(|model| model.oid)))
            .order_by_asc(scope::Column::Code)
            .into_tuple::<(Uuid, String)>()
            .all(db)
            .await
            .map_err(storage)?;
        for (resource, code) in rows {
            scopes.entry(resource).or_default().push(code);
        }
    }
    Ok(models
        .into_iter()
        .map(|model| ApiResourceRecord {
            accepted_scopes: scopes.remove(&model.oid).unwrap_or_default(),
            oid: ResourceOid(model.oid),
            uri: model.uri,
            name: model.name,
            enabled: model.enabled,
            version: model.version,
            created_at: utc(model.created_at),
            updated_at: model.updated_at.map(utc),
        })
        .collect())
}

async fn to_record<C: ConnectionTrait>(
    db: &C,
    model: resource::Model,
) -> Result<ApiResourceRecord, RbacManagementRepositoryError> {
    to_records(db, vec![model]).await?.pop().ok_or_else(corrupt)
}

/// Lock a resource other than the reserved management API for a change.
async fn lock_resource(
    txn: &DatabaseTransaction,
    oid: ResourceOid,
    expected_version: Uuid,
) -> Result<resource::Model, RbacManagementRepositoryError> {
    let resource = resource::Entity::find_by_id(Uuid::from(oid))
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Resource))?;
    if resource.uri == API_RESOURCE {
        return Err(RbacManagementRepositoryError::Protected(
            RbacProtectedKind::ReservedResource,
        ));
    }
    check_version(resource.version, expected_version)?;
    Ok(resource)
}

/// A locked resource with its change token and modification time renewed.
fn renewed(resource: resource::Model) -> resource::ActiveModel {
    let mut active: resource::ActiveModel = resource.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(chrono::Utc::now().into()));
    active
}

impl RbacManagementRepositoryImpl {
    pub(crate) async fn resource_find(
        &self,
        oid: ResourceOid,
    ) -> Result<Option<ApiResourceRecord>, RbacManagementRepositoryError> {
        match resource::Entity::find_by_id(Uuid::from(oid))
            .one(&self.db)
            .await
            .map_err(storage)?
        {
            Some(model) => to_record(&self.db, model).await.map(Some),
            None => Ok(None),
        }
    }

    pub(crate) async fn resource_list(
        &self,
        query: ResourceQuery,
    ) -> Result<Page<ApiResourceRecord>, RbacManagementRepositoryError> {
        let column = match query.order {
            ResourceOrder::CreatedAtAsc | ResourceOrder::CreatedAtDesc => {
                resource::Column::CreatedAt
            }
            ResourceOrder::NameAsc | ResourceOrder::NameDesc => resource::Column::Name,
            ResourceOrder::UriAsc | ResourceOrder::UriDesc => resource::Column::Uri,
        };
        let order = KeysetOrder::new(
            (resource::Entity, column),
            (resource::Entity, resource::Column::Oid),
            query.order.is_descending(),
        );
        let mut select = resource::Entity::find();
        if let Some(term) = &query.filter.query {
            select = select.filter(
                Condition::any()
                    .add(contains_text(
                        Expr::col((resource::Entity, resource::Column::Name)),
                        term,
                    ))
                    .add(contains_text(
                        Expr::col((resource::Entity, resource::Column::Uri)),
                        term,
                    )),
            );
        }
        if let Some(enabled) = query.filter.enabled {
            select = select.filter(resource::Column::Enabled.eq(enabled));
        }
        let models = select
            .keyset(&order, &query.window)
            .map_err(storage)?
            .all(&self.db)
            .await
            .map_err(storage)?;
        let (models, rows) = KeysetRows::from_fetched(&query.window, models).take();
        let items = to_records(&self.db, models)
            .await?
            .into_iter()
            .map(|item| {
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
                PageItem { cursor, item }
            })
            .collect();
        Ok(rows.into_page(items))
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
        let inserted = resource::Entity::insert(resource::ActiveModel {
            oid: Set(Uuid::from(command.resource_oid)),
            uri: Set(command.uri),
            name: Set(command.name),
            enabled: Set(true),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::column(resource::Column::Uri)
                .do_nothing()
                .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .map_err(storage)?;
        if inserted == 0 {
            return Err(RbacManagementRepositoryError::Duplicate(
                RbacDuplicateKind::ResourceUri,
            ));
        }
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::ResourceCreate,
                Uuid::from(command.resource_oid),
            ),
        )
        .await?;
        let resource = resource::Entity::find_by_id(Uuid::from(command.resource_oid))
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(RbacEntityKind::Resource))?;
        let record = to_record(&txn, resource).await?;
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
        let resource = lock_resource(&txn, command.resource_oid, command.expected_version).await?;
        let Some(name) = command.name else {
            return Err(RbacManagementRepositoryError::EmptyUpdate);
        };
        let mut changes = AuditChanges::new();
        changes.diff(AuditField::Name, &resource.name, &name);
        let mut active = renewed(resource);
        active.name = Set(name);
        let resource = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::ResourceUpdate,
                Uuid::from(command.resource_oid),
            )
            .changes(changes),
        )
        .await?;
        let record = to_record(&txn, resource).await?;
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
        let resource = lock_resource(&txn, command.resource_oid, command.expected_version).await?;
        if resource.enabled == enabled {
            let record = to_record(&txn, resource).await?;
            txn.commit().await.map_err(storage)?;
            return Ok(record);
        }
        if enabled {
            let scope_ids = scope::Entity::find()
                .select_only()
                .column(scope::Column::Id)
                .filter(scope::Column::ResourceId.eq(resource.oid))
                .filter(scope::Column::Enabled.eq(true))
                .into_tuple::<i64>()
                .all(&txn)
                .await
                .map_err(storage)?
                .into_iter()
                .collect();
            delegation::ensure_delegable_permissions(&txn, &command.authority, &scope_ids).await?;
        }
        let mut active = renewed(resource);
        active.enabled = Set(enabled);
        let resource = active.update(&txn).await.map_err(storage)?;
        withdraw_resource_authorization_artifacts(&txn, resource.oid)
            .await
            .map_err(storage)?;
        withdraw_affected_users_in_txn(&txn, AuthorityChange::Resource(resource.oid))
            .await
            .map_err(storage)?;
        append_guarded_audit(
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
        let record = to_record(&txn, resource).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}
