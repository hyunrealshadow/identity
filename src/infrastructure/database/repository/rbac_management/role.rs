//! Role persistence and explicit role-permission membership.

use std::collections::BTreeSet;

use identity_application::rbac::{
    CreateRoleTransaction, RbacEntityKind, RbacManagementRepositoryError, RbacProtectedKind,
    RoleFilter, RoleOrder, RoleQuery, RoleRecord, RoleStateTransaction,
    SetRolePermissionsTransaction, UpdateRoleTransaction,
};
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::ManagementScope,
    pagination::{Page, PageItem, SortKey},
    rbac::{LocalizedMetadata, RoleOid, RolePermissionOid},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseTransaction, EntityTrait, PaginatorTrait,
    QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, Func, Query, SelectStatement},
};
use uuid::Uuid;

use super::{
    RbacManagementRepositoryImpl,
    audit::scope_refs,
    catalog::resolve_scopes,
    delegation,
    support::{check_version, corrupt, not_found, parse_localized_metadata, storage},
};
use crate::database::{
    entity::{role, role_permission, scope},
    repository::{
        authorization_lifecycle::{AuthorityChange, withdraw_affected_users_in_txn},
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        localized,
        management_authority::{append_guarded_audit, recheck_authority},
        sql_support::{contains_text, utc},
    },
};

fn to_record(model: role::Model) -> Result<RoleRecord, RbacManagementRepositoryError> {
    let metadata = parse_localized_metadata(model.names, model.descriptions)?;
    Ok(RoleRecord {
        oid: RoleOid(model.oid),
        name: model.name,
        description: model.description,
        built_in: model.built_in,
        names: metadata.names,
        descriptions: metadata.descriptions,
        enabled: model.enabled,
        version: model.version,
        created_at: utc(model.created_at),
        updated_at: model.updated_at.map(utc),
    })
}

fn find_by_oid(oid: RoleOid) -> sea_orm::Select<role::Entity> {
    role::Entity::find().filter(role::Column::Oid.eq(Uuid::from(oid)))
}

/// Lock a custom role for a definition or membership change.
async fn lock_custom_role(
    txn: &DatabaseTransaction,
    oid: RoleOid,
    expected_version: Uuid,
) -> Result<role::Model, RbacManagementRepositoryError> {
    let role = find_by_oid(oid)
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Role))?;
    if role.built_in {
        return Err(RbacManagementRepositoryError::Protected(
            RbacProtectedKind::BuiltInRole,
        ));
    }
    check_version(role.version, expected_version)?;
    Ok(role)
}

/// A locked role with its change token and modification time renewed.
fn renewed(role: role::Model) -> role::ActiveModel {
    let mut active: role::ActiveModel = role.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(chrono::Utc::now().into()));
    active
}

async fn permission_ids(
    txn: &DatabaseTransaction,
    role_id: i64,
) -> Result<BTreeSet<i64>, RbacManagementRepositoryError> {
    Ok(role_permission::Entity::find()
        .select_only()
        .column(role_permission::Column::ScopeId)
        .filter(role_permission::Column::RoleId.eq(role_id))
        .into_tuple::<i64>()
        .all(txn)
        .await
        .map_err(storage)?
        .into_iter()
        .collect())
}

/// Permanently withdraw every user whose effective authority includes this
/// role. Callers already hold the unified authorization lifecycle lock.
async fn withdraw_role_users(
    txn: &DatabaseTransaction,
    role_id: i64,
) -> Result<(), RbacManagementRepositoryError> {
    withdraw_affected_users_in_txn(txn, AuthorityChange::Role(role_id))
        .await
        .map_err(storage)
}

/// Any translation of a localized column matching `term`.
fn any_translation(column: role::Column, term: &str) -> SelectStatement {
    const TRANSLATION: &str = "translation";
    Query::select()
        .expr(Expr::val(1))
        .from_function(
            Func::cust("jsonb_each_text").arg(Expr::col((role::Entity, column))),
            TRANSLATION,
        )
        .and_where(contains_text(Expr::col((TRANSLATION, "value")), term))
        .to_owned()
}

fn filtered(filter: &RoleFilter) -> sea_orm::Select<role::Entity> {
    let mut select = role::Entity::find();
    if let Some(term) = &filter.query {
        select = select.filter(
            Condition::any()
                .add(contains_text(
                    Expr::col((role::Entity, role::Column::Name)),
                    term,
                ))
                .add(contains_text(
                    Expr::col((role::Entity, role::Column::Description)),
                    term,
                ))
                .add(Expr::exists(any_translation(role::Column::Names, term)))
                .add(Expr::exists(any_translation(
                    role::Column::Descriptions,
                    term,
                ))),
        );
    }
    if let Some(enabled) = filter.enabled {
        select = select.filter(role::Column::Enabled.eq(enabled));
    }
    if let Some(built_in) = filter.built_in {
        select = select.filter(role::Column::BuiltIn.eq(built_in));
    }
    if let Some(scope_oid) = filter.scope_oid {
        // Role membership is filtered before keyset pagination and LIMIT; an
        // unfiltered page is never loaded and discarded in memory.
        select = select.filter(
            role::Column::Id.in_subquery(
                role_permission::Entity::find()
                    .select_only()
                    .column(role_permission::Column::RoleId)
                    .inner_join(scope::Entity)
                    .filter(scope::Column::Oid.eq(scope_oid.0))
                    .into_query(),
            ),
        );
    }
    select
}

impl RbacManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "role.count"))]
    pub(crate) async fn role_count(
        &self,
        filter: RoleFilter,
    ) -> Result<u64, RbacManagementRepositoryError> {
        filtered(&filter).count(&self.db).await.map_err(storage)
    }

    pub(crate) async fn role_find(
        &self,
        oid: RoleOid,
    ) -> Result<Option<RoleRecord>, RbacManagementRepositoryError> {
        find_by_oid(oid)
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(to_record)
            .transpose()
    }

    pub(crate) async fn roles_find(
        &self,
        oids: Vec<RoleOid>,
    ) -> Result<Vec<RoleRecord>, RbacManagementRepositoryError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        role::Entity::find()
            .filter(role::Column::Oid.is_in(oids.into_iter().map(Uuid::from)))
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(to_record)
            .collect()
    }

    pub(crate) async fn role_list(
        &self,
        query: RoleQuery,
    ) -> Result<Page<RoleRecord>, RbacManagementRepositoryError> {
        let column = match query.order {
            RoleOrder::CreatedAtAsc | RoleOrder::CreatedAtDesc => role::Column::CreatedAt,
            RoleOrder::NameAsc | RoleOrder::NameDesc => role::Column::Name,
        };
        let order = KeysetOrder::new(
            (role::Entity, column),
            (role::Entity, role::Column::Id),
            query.order.is_descending(),
        );
        let models = filtered(&query.filter)
            .keyset(&order, &query.window)
            .map_err(storage)?
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, models).into_page(|model| {
            let id = model.id;
            let item = to_record(model)?;
            let cursor = match query.order {
                RoleOrder::CreatedAtAsc | RoleOrder::CreatedAtDesc => {
                    SortKey::created_at_id(item.created_at, id)
                }
                RoleOrder::NameAsc | RoleOrder::NameDesc => SortKey::text_id(item.name.clone(), id),
            };
            Ok(PageItem { cursor, item })
        })
    }

    pub(crate) async fn role_create(
        &self,
        command: CreateRoleTransaction,
    ) -> Result<RoleRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let (names, descriptions) = localized::encode_metadata(&command.metadata);
        let role = role::ActiveModel {
            oid: Set(Uuid::from(command.role_oid)),
            name: Set(command.name),
            description: Set(command.description),
            names: Set(names),
            descriptions: Set(descriptions),
            built_in: Set(false),
            enabled: Set(true),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::RoleCreate, Uuid::from(command.role_oid)),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn role_update(
        &self,
        command: UpdateRoleTransaction,
    ) -> Result<RoleRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let role = lock_custom_role(&txn, command.role_oid, command.expected_version).await?;
        let current = to_record(role.clone())?;
        if command.name.is_none()
            && command.description.is_none()
            && command.names.is_none()
            && command.descriptions.is_none()
        {
            return Err(RbacManagementRepositoryError::EmptyUpdate);
        }
        let current_metadata = current.metadata();
        // Independent partial patches: the locked current row supplies every
        // omitted field. An explicit empty descriptions list is preserved as
        // "clear"; an omitted names field preserves the current translations.
        let metadata = LocalizedMetadata::canonicalize(
            command
                .names
                .unwrap_or_else(|| current_metadata.names.clone()),
            command
                .descriptions
                .unwrap_or_else(|| current_metadata.descriptions.clone()),
        )
        .map_err(|_| corrupt())?;
        let name = command.name.unwrap_or_else(|| current.name.clone());
        let description = command
            .description
            .unwrap_or_else(|| current.description.clone());
        let mut changes = AuditChanges::new();
        changes
            .diff(AuditField::Name, &current.name, &name)
            .diff(AuditField::Description, &current.description, &description)
            .localized(&current_metadata, &metadata);
        let (names, descriptions) = localized::encode_metadata(&metadata);
        // Display edits advance the row's UUID change token. They do not fan
        // out user authority: only enable/disable and membership changes do.
        let mut active = renewed(role);
        active.name = Set(name);
        active.description = Set(description);
        active.names = Set(names);
        active.descriptions = Set(descriptions);
        let role = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::RoleUpdate, Uuid::from(command.role_oid))
                .changes(changes),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn role_set_enabled(
        &self,
        command: RoleStateTransaction,
        enabled: bool,
    ) -> Result<RoleRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let role = lock_custom_role(&txn, command.role_oid, command.expected_version).await?;
        if role.enabled == enabled {
            txn.commit().await.map_err(storage)?;
            return to_record(role);
        }
        if enabled {
            let scopes = permission_ids(&txn, role.id).await?;
            delegation::ensure_delegable_permissions(&txn, &command.authority, &scopes).await?;
        }
        let mut active = renewed(role);
        active.enabled = Set(enabled);
        let role = active.update(&txn).await.map_err(storage)?;
        withdraw_role_users(&txn, role.id).await?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::toggle(enabled, AuditAction::RoleEnable, AuditAction::RoleDisable),
                Uuid::from(command.role_oid),
            ),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn role_set_permissions(
        &self,
        command: SetRolePermissionsTransaction,
    ) -> Result<RoleRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let role = lock_custom_role(&txn, command.role_oid, command.expected_version).await?;
        let mut requested_ids = BTreeSet::new();
        for scope in resolve_scopes(&txn, &command.scope_oids).await? {
            // Role grants are concrete API-scope memberships. Protocol scopes
            // have no resource and selectors would smuggle future codes; both
            // are rejected before the replacement write.
            if scope.resource_id.is_none() || scope.code.contains('*') {
                return Err(RbacManagementRepositoryError::ScopeNotBusiness { scope: scope.code });
            }
            requested_ids.insert(scope.id);
        }
        delegation::validate_built_in_permission_references(&txn, &command.scope_oids).await?;
        let current_ids = permission_ids(&txn, role.id).await?;
        if current_ids == requested_ids {
            txn.commit().await.map_err(storage)?;
            return to_record(role);
        }
        let added: BTreeSet<i64> = requested_ids.difference(&current_ids).copied().collect();
        let removed: BTreeSet<i64> = current_ids.difference(&requested_ids).copied().collect();
        delegation::ensure_delegable_permissions(&txn, &command.authority, &added).await?;
        let mut permission_changes = AuditChanges::new();
        permission_changes.delta(
            AuditField::Permissions,
            &scope_refs(&txn, &added).await?,
            &scope_refs(&txn, &removed).await?,
        );
        role_permission::Entity::delete_many()
            .filter(role_permission::Column::RoleId.eq(role.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        if !requested_ids.is_empty() {
            role_permission::Entity::insert_many(requested_ids.into_iter().map(|scope_id| {
                role_permission::ActiveModel {
                    oid: Set(Uuid::from(RolePermissionOid::new())),
                    role_id: Set(role.id),
                    scope_id: Set(scope_id),
                    ..Default::default()
                }
            }))
            .exec_without_returning(&txn)
            .await
            .map_err(storage)?;
        }
        let role = renewed(role).update(&txn).await.map_err(storage)?;
        withdraw_role_users(&txn, role.id).await?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::RolePermissionUpdate,
                Uuid::from(command.role_oid),
            )
            .changes(permission_changes),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}
