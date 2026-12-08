//! Role persistence and explicit role-permission membership.

use std::collections::BTreeSet;

use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::{
        AuthorizationEntityKind, AuthorizationProtectedKind, AuthorizationRepositoryError,
        AuthorizationVersion, CreateRoleTransaction, LocalizedMetadata, ManagementScope, Role,
        RoleFilter, RoleOid, RoleOrder, RolePermissionOid, RoleQuery, RoleStateTransaction,
        SetRolePermissionsTransaction, UpdateRoleTransaction,
    },
    pagination::{Page, PageItem, SortKey},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseTransaction, EntityTrait, PaginatorTrait,
    QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, Func, Query, SelectStatement},
};
use uuid::Uuid;

use super::PgRoleRepository;
use crate::database::{
    entity::{role, role_permission, scope},
    repository::{
        authorization::{
            audit::scope_refs,
            authority_guard::{append_guarded_audit, recheck_authority},
            catalog::resolve_scopes,
            delegation,
            support::{check_version, corrupt, not_found, parse_localized_metadata, storage},
        },
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        localized,
        sql_support::{contains_text, utc},
    },
};

fn to_record(model: role::Model) -> Result<Role, AuthorizationRepositoryError> {
    let metadata = parse_localized_metadata(model.names, model.descriptions)?;
    Ok(Role {
        oid: RoleOid::from_uuid(model.oid),
        name: model.name,
        description: model.description,
        built_in: model.built_in,
        metadata,
        enabled: model.enabled,
        version: AuthorizationVersion::from_uuid(model.version),
        created_at: utc(model.created_at),
        updated_at: model.updated_at.map(utc),
    })
}

fn find_by_oid(oid: RoleOid) -> sea_orm::Select<role::Entity> {
    role::Entity::find().filter(role::Column::Oid.eq(oid.as_uuid()))
}

/// Lock a custom role for a definition or membership change.
async fn lock_custom_role(
    txn: &DatabaseTransaction,
    oid: RoleOid,
    expected_version: Uuid,
) -> Result<role::Model, AuthorizationRepositoryError> {
    let role = find_by_oid(oid)
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(AuthorizationEntityKind::Role))?;
    if role.built_in {
        return Err(AuthorizationRepositoryError::Protected(
            AuthorizationProtectedKind::BuiltInRole,
        ));
    }
    check_version(role.version, expected_version)?;
    Ok(role)
}

/// A locked role with its change token and modification time renewed.
fn renewed(role: role::Model) -> role::ActiveModel {
    let mut active: role::ActiveModel = role.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(jiff::Timestamp::now().into()));
    active
}

async fn permission_ids(
    txn: &DatabaseTransaction,
    role_id: i64,
) -> Result<BTreeSet<i64>, AuthorizationRepositoryError> {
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
                    .filter(scope::Column::Oid.eq(scope_oid.as_uuid()))
                    .into_query(),
            ),
        );
    }
    select
}

impl PgRoleRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "role.count"))]
    pub(crate) async fn role_count(
        &self,
        filter: RoleFilter,
    ) -> Result<u64, AuthorizationRepositoryError> {
        filtered(&filter).count(&self.db).await.map_err(storage)
    }

    pub(crate) async fn role_find(
        &self,
        oid: RoleOid,
    ) -> Result<Option<Role>, AuthorizationRepositoryError> {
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
    ) -> Result<Vec<Role>, AuthorizationRepositoryError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        role::Entity::find()
            .filter(role::Column::Oid.is_in(oids.iter().map(RoleOid::as_uuid)))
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
    ) -> Result<Page<Role>, AuthorizationRepositoryError> {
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
    ) -> Result<Role, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let (names, descriptions) = localized::encode_metadata(&command.metadata);
        let role = role::ActiveModel {
            oid: Set(command.role_oid.as_uuid()),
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
            AuditRecord::success(AuditAction::RoleCreate, command.role_oid.as_uuid()),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn role_update(
        &self,
        command: UpdateRoleTransaction,
    ) -> Result<Role, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let role = lock_custom_role(&txn, command.role_oid, command.expected_version).await?;
        let current = to_record(role.clone())?;
        if command.name.is_none()
            && command.description.is_none()
            && command.names.is_none()
            && command.descriptions.is_none()
        {
            return Err(AuthorizationRepositoryError::EmptyUpdate);
        }
        let current_metadata = current.metadata.clone();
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
            AuditRecord::success(AuditAction::RoleUpdate, command.role_oid.as_uuid())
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
    ) -> Result<Role, AuthorizationRepositoryError> {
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
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::toggle(enabled, AuditAction::RoleEnable, AuditAction::RoleDisable),
                command.role_oid.as_uuid(),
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
    ) -> Result<Role, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::RolesWrite, None).await?;
        let role = lock_custom_role(&txn, command.role_oid, command.expected_version).await?;
        let mut requested_ids = BTreeSet::new();
        for scope in resolve_scopes(&txn, &command.scope_oids).await? {
            // Role grants are concrete API-scope memberships. Protocol scopes
            // have no resource and selectors would smuggle future codes; both
            // are rejected before the replacement write.
            if scope.resource_id.is_none() || scope.code.contains('*') {
                return Err(AuthorizationRepositoryError::ScopeNotBusiness { scope: scope.code });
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
                    oid: Set(RolePermissionOid::generate().as_uuid()),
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
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::RolePermissionUpdate,
                command.role_oid.as_uuid(),
            )
            .changes(permission_changes),
        )
        .await?;
        let record = to_record(role)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}
