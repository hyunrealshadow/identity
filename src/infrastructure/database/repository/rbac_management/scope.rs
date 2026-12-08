//! Canonical scope catalog persistence.
//!
//! A scope row is the single definition shared by roles, clients, consent,
//! token issuance and resource projections. API scopes own `resource_id`;
//! protocol/identity scopes leave it `NULL`.

use std::collections::BTreeSet;

use identity_application::rbac::{
    CreateScopeTransaction, RbacDuplicateKind, RbacEntityKind, RbacManagementRepositoryError,
    RbacProtectedKind, ScopeFilter, ScopeOid, ScopeOrder, ScopeQuery, ScopeRecord,
    ScopeStateTransaction, UpdateScopeTransaction,
};
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::ManagementScope,
    openid_connect::API_RESOURCE,
    pagination::{Page, PageItem, SortKey},
    rbac,
    rbac::{LocalizedMetadata, LocalizedText, PermissionCode, ResourceOid},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter,
    QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait, Func, OnConflict},
};
use uuid::Uuid;

use super::{
    RbacManagementRepositoryImpl, delegation,
    support::{check_version, corrupt, not_found, parse_localized_metadata, storage},
};
use crate::database::{
    entity::{resource, role, role_permission, scope},
    repository::{
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        localized,
        management_authority::{append_guarded_audit, recheck_authority},
        sql_support::{contains_text, utc},
    },
};

pub(crate) fn to_record(model: scope::Model) -> Result<ScopeRecord, RbacManagementRepositoryError> {
    let metadata = parse_localized_metadata(model.names, model.descriptions)?;
    Ok(ScopeRecord {
        oid: ScopeOid(model.oid),
        resource_oid: model.resource_id.map(ResourceOid),
        code: model.code,
        name: model.name,
        names: metadata.names,
        description: model.description,
        descriptions: metadata.descriptions,
        built_in: model.built_in,
        enabled: model.enabled,
        version: model.version,
        created_at: utc(model.created_at),
        updated_at: model.updated_at.map(utc),
    })
}

fn find_by_oid(oid: ScopeOid) -> sea_orm::Select<scope::Entity> {
    scope::Entity::find().filter(scope::Column::Oid.eq(oid.0))
}

/// Lock a custom scope for a definition or state change.
async fn lock_custom_scope(
    txn: &DatabaseTransaction,
    oid: ScopeOid,
    expected_version: Uuid,
) -> Result<scope::Model, RbacManagementRepositoryError> {
    let scope = find_by_oid(oid)
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Scope))?;
    if scope.built_in {
        return Err(RbacManagementRepositoryError::Protected(
            RbacProtectedKind::BuiltInScope,
        ));
    }
    check_version(scope.version, expected_version)?;
    Ok(scope)
}

/// A locked scope with its change token and modification time renewed.
fn renewed(scope: scope::Model) -> scope::ActiveModel {
    let mut active: scope::ActiveModel = scope.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(jiff::Timestamp::now().into()));
    active
}

fn scope_metadata(
    names: Vec<LocalizedText>,
    descriptions: Vec<LocalizedText>,
) -> Result<LocalizedMetadata, RbacManagementRepositoryError> {
    LocalizedMetadata::canonicalize(names, descriptions).map_err(|_| corrupt())
}

/// Whether the code names one exact scope rather than a selector.
fn is_concrete_code() -> Expr {
    Expr::expr(Func::cust("strpos").args([
        Expr::col((scope::Entity, scope::Column::Code)),
        Expr::val("*"),
    ]))
    .eq(0)
}

fn filtered(filter: &ScopeFilter) -> sea_orm::Select<scope::Entity> {
    let mut select = scope::Entity::find();
    if let Some(term) = &filter.query {
        select = select.filter(contains_text(
            Expr::col((scope::Entity, scope::Column::Code)),
            term,
        ));
    }
    if let Some(built_in) = filter.built_in {
        select = select.filter(scope::Column::BuiltIn.eq(built_in));
    }
    if let Some(enabled) = filter.enabled {
        select = select.filter(scope::Column::Enabled.eq(enabled));
    }
    if filter.api_only {
        // Console pickers show only concrete resource API permissions, not
        // protocol scopes or wildcard selector definitions.
        select = select
            .filter(scope::Column::ResourceId.is_not_null())
            .filter(is_concrete_code());
    }
    if filter.protocol_only {
        select = select
            .filter(scope::Column::ResourceId.is_null())
            .filter(is_concrete_code());
    }
    if let Some(resource_oid) = filter.resource_oid {
        select = select.filter(scope::Column::ResourceId.eq(Uuid::from(resource_oid)));
    }
    if let Some(role_oid) = filter.role_oid {
        select = select.filter(
            scope::Column::Id.in_subquery(
                role_permission::Entity::find()
                    .select_only()
                    .column(role_permission::Column::ScopeId)
                    .inner_join(role::Entity)
                    .filter(role::Column::Oid.eq(Uuid::from(role_oid)))
                    .into_query(),
            ),
        );
    }
    select
}

impl RbacManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "scope.count"))]
    pub(crate) async fn scope_count(
        &self,
        filter: ScopeFilter,
    ) -> Result<u64, RbacManagementRepositoryError> {
        filtered(&filter).count(&self.db).await.map_err(storage)
    }

    pub(crate) async fn scope_find(
        &self,
        oid: ScopeOid,
    ) -> Result<Option<ScopeRecord>, RbacManagementRepositoryError> {
        find_by_oid(oid)
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(to_record)
            .transpose()
    }

    pub(crate) async fn scope_list(
        &self,
        query: ScopeQuery,
    ) -> Result<Page<ScopeRecord>, RbacManagementRepositoryError> {
        let column = match query.order {
            ScopeOrder::CreatedAtAsc | ScopeOrder::CreatedAtDesc => scope::Column::CreatedAt,
            ScopeOrder::CodeAsc | ScopeOrder::CodeDesc => scope::Column::Code,
        };
        let order = KeysetOrder::new(
            (scope::Entity, column),
            (scope::Entity, scope::Column::Id),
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
                ScopeOrder::CreatedAtAsc | ScopeOrder::CreatedAtDesc => {
                    SortKey::created_at_id(item.created_at, id)
                }
                ScopeOrder::CodeAsc | ScopeOrder::CodeDesc => {
                    SortKey::text_id(item.code.clone(), id)
                }
            };
            Ok(PageItem { cursor, item })
        })
    }

    pub(crate) async fn scope_create(
        &self,
        command: CreateScopeTransaction,
    ) -> Result<ScopeRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let code = PermissionCode::parse(command.code.as_str()).map_err(|_| {
            RbacManagementRepositoryError::InvalidPermissionCode {
                code: command.code.clone(),
            }
        })?;
        let code = code.as_str().to_owned();
        rbac::validate_business_scope_reference(&code).map_err(|_| {
            RbacManagementRepositoryError::ScopeNotBusiness {
                scope: code.clone(),
            }
        })?;
        let resource = resource::Entity::find_by_id(Uuid::from(command.resource_oid))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(RbacEntityKind::Resource))?;
        if resource.uri == API_RESOURCE {
            return Err(RbacManagementRepositoryError::Protected(
                RbacProtectedKind::ReservedResource,
            ));
        }
        let metadata = scope_metadata(command.names, command.descriptions)?;
        let (names, descriptions) = localized::encode_metadata(&metadata);
        let inserted = scope::Entity::insert(scope::ActiveModel {
            oid: Set(command.scope_oid.0),
            resource_id: Set(Some(Uuid::from(command.resource_oid))),
            code: Set(code),
            name: Set(command.name),
            names: Set(names),
            description: Set(command.description),
            descriptions: Set(descriptions),
            built_in: Set(false),
            enabled: Set(true),
            ..Default::default()
        })
        .on_conflict(OnConflict::new().do_nothing().to_owned())
        .exec_without_returning(&txn)
        .await
        .map_err(storage)?;
        if inserted == 0 {
            return Err(RbacManagementRepositoryError::Duplicate(
                RbacDuplicateKind::ScopeCode,
            ));
        }
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::ScopeCreate, command.scope_oid.0),
        )
        .await?;
        let scope = find_by_oid(command.scope_oid)
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(RbacEntityKind::Scope))?;
        let record = to_record(scope)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn scope_update(
        &self,
        command: UpdateScopeTransaction,
    ) -> Result<ScopeRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let scope = lock_custom_scope(&txn, command.scope_oid, command.expected_version).await?;
        let current = to_record(scope.clone())?;
        if command.name.is_none()
            && command.names.is_none()
            && command.description.is_none()
            && command.descriptions.is_none()
        {
            return Err(RbacManagementRepositoryError::EmptyUpdate);
        }
        let metadata = scope_metadata(
            command.names.unwrap_or_else(|| current.names.clone()),
            command
                .descriptions
                .unwrap_or_else(|| current.descriptions.clone()),
        )?;
        let (names, descriptions) = localized::encode_metadata(&metadata);
        let name = command.name.unwrap_or_else(|| current.name.clone());
        let description = command
            .description
            .unwrap_or_else(|| current.description.clone());
        let mut changes = AuditChanges::new();
        changes
            .diff(AuditField::Name, &current.name, &name)
            .diff(AuditField::Description, &current.description, &description)
            .diff(
                AuditField::Names,
                &serde_json::to_value(&current.names).ok(),
                &serde_json::to_value(&metadata.names).ok(),
            )
            .diff(
                AuditField::Descriptions,
                &serde_json::to_value(&current.descriptions).ok(),
                &serde_json::to_value(&metadata.descriptions).ok(),
            );
        let mut active = renewed(scope);
        active.name = Set(name);
        active.names = Set(names);
        active.description = Set(description);
        active.descriptions = Set(descriptions);
        let scope = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::ScopeUpdate, command.scope_oid.0).changes(changes),
        )
        .await?;
        let record = to_record(scope)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn scope_set_enabled(
        &self,
        command: ScopeStateTransaction,
        enabled: bool,
    ) -> Result<ScopeRecord, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let scope = lock_custom_scope(&txn, command.scope_oid, command.expected_version).await?;
        if scope.enabled == enabled {
            txn.commit().await.map_err(storage)?;
            return to_record(scope);
        }
        if enabled {
            delegation::ensure_delegable_permissions(
                &txn,
                &command.authority,
                &BTreeSet::from([scope.id]),
            )
            .await?;
        }
        let mut active = renewed(scope);
        active.enabled = Set(enabled);
        let scope = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::toggle(enabled, AuditAction::ScopeEnable, AuditAction::ScopeDisable),
                command.scope_oid.0,
            ),
        )
        .await?;
        let record = to_record(scope)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use identity_application::{
        authorization::ManagementAuthority,
        rbac::{CreateScopeTransaction, RbacManagementRepositoryError, RbacProtectedKind},
    };
    use identity_domain::{
        authorization::{
            ActorContext, ManagementScope, RequestId, trusted_built_in_permission_oid,
        },
        openid_connect::API_RESOURCE,
        rbac::ResourceOid,
    };
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use uuid::Uuid;

    use crate::database::{
        entity::resource, repository::rbac_management::RbacManagementRepositoryImpl,
    };

    #[tokio::test]
    async fn scope_create_rejects_reserved_graphql_api_resource() {
        let now = Timestamp::now();
        let client_oid = Uuid::new_v4();
        let resource_oid = Uuid::new_v4();
        let reserved_resource = resource::Model {
            oid: resource_oid,
            uri: API_RESOURCE.to_owned(),
            name: "GraphQL".to_owned(),
            enabled: true,
            version: Uuid::new_v4(),
            created_at: now.into(),
            updated_at: None,
        };
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            // lock_owner_lifecycle
            .append_exec_results([MockExecResult {
                last_insert_id: 0,
                rows_affected: 1,
            }])
            // recheck_issuing_client
            .append_query_results([[BTreeMap::from([("id".to_owned(), Value::BigInt(Some(1)))])]])
            // recheck_client_ceiling count
            .append_query_results([[BTreeMap::from([(
                "num_items".to_owned(),
                Value::BigInt(Some(1)),
            )])]])
            // load_client_scope_authority: enabled_client_id_by_oid
            .append_query_results([[BTreeMap::from([("id".to_owned(), Value::BigInt(Some(1)))])]])
            // load_client_scope_authority: scopes (oid, code)
            .append_query_results([[BTreeMap::from([
                (
                    "col_0".to_owned(),
                    Value::Uuid(Some(trusted_built_in_permission_oid(
                        ManagementScope::ScopesWrite,
                    ))),
                ),
                (
                    "col_1".to_owned(),
                    Value::String(Some(ManagementScope::ScopesWrite.name().to_owned())),
                ),
            ])]])
            // recent_authentication_ttl (setting lookup falls back to default when empty)
            .append_query_results([Vec::<BTreeMap<String, Value>>::new()])
            // lock target resource
            .append_query_results([[reserved_resource]])
            .into_connection();

        let repo = RbacManagementRepositoryImpl::new(db);
        let err = repo
            .scope_create(CreateScopeTransaction {
                authority: ManagementAuthority::new(
                    ActorContext::for_client(
                        identity_domain::client::ClientOid::from_uuid(client_oid),
                        RequestId::new("test-req").unwrap(),
                        None,
                    ),
                    BTreeSet::from([ManagementScope::ScopesWrite]),
                    identity_domain::client::ClientOid::from_uuid(client_oid),
                ),
                scope_oid: identity_application::rbac::ScopeOid(Uuid::new_v4()),
                resource_oid: ResourceOid(resource_oid),
                code: "custom.read".to_owned(),
                name: "Custom".to_owned(),
                names: Vec::new(),
                description: String::new(),
                descriptions: Vec::new(),
            })
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            RbacManagementRepositoryError::Protected(RbacProtectedKind::ReservedResource)
        ));
    }
}
