//! Canonical scope catalog persistence.
//!
//! A scope row is the single definition shared by roles, clients, consent,
//! token issuance and resource projections. API scopes own `resource_id`;
//! protocol/identity scopes leave it `NULL`.

use std::collections::{BTreeSet, HashMap};

use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::{
        AuthorizationDuplicateKind, AuthorizationEntityKind, AuthorizationProtectedKind,
        AuthorizationRepositoryError, CreateScopeTransaction, LocalizedMetadata, LocalizedText,
        ManagementScope, PermissionCode, ResourceOid, Scope, ScopeFilter, ScopeOid, ScopeOrder,
        ScopeQuery, ScopeStateTransaction, UpdateScopeTransaction,
        validate_business_scope_reference,
    },
    pagination::{Page, PageItem, SortKey},
    protocol::API_RESOURCE,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait,
    PaginatorTrait, QueryFilter, QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, ExprTrait, Func, OnConflict},
};
use uuid::Uuid;

use super::PgResourceRepository;
use crate::database::{
    entity::{resource, role, role_permission, scope},
    repository::{
        authorization::{
            authority_guard::{append_guarded_audit, recheck_authority},
            delegation,
            support::{
                check_version, corrupt, not_found, parse_localized_metadata, resource_id_of,
                storage,
            },
        },
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        localized,
        sql_support::{contains_text, utc},
    },
};

/// The OIDs of the resources `models` belong to, by resource `id`.
pub(crate) async fn resource_oids<'a, C: ConnectionTrait>(
    connection: &C,
    models: impl IntoIterator<Item = &'a scope::Model>,
) -> Result<HashMap<i64, ResourceOid>, AuthorizationRepositoryError> {
    let ids: BTreeSet<i64> = models
        .into_iter()
        .filter_map(|model| model.resource_id)
        .collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(resource::Entity::find()
        .select_only()
        .column(resource::Column::Id)
        .column(resource::Column::Oid)
        .filter(resource::Column::Id.is_in(ids))
        .into_tuple::<(i64, Uuid)>()
        .all(connection)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|(id, oid)| (id, ResourceOid::from_uuid(oid)))
        .collect())
}

/// `model` as a scope, its resource read from `resources`.
pub(crate) fn to_record(
    model: scope::Model,
    resources: &HashMap<i64, ResourceOid>,
) -> Result<Scope, AuthorizationRepositoryError> {
    let resource_oid = model
        .resource_id
        .map(|id| resources.get(&id).copied().ok_or_else(corrupt))
        .transpose()?;
    let metadata = parse_localized_metadata(model.names, model.descriptions)?;
    Ok(Scope {
        oid: ScopeOid::from_uuid(model.oid),
        resource_oid,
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
    scope::Entity::find().filter(scope::Column::Oid.eq(oid.as_uuid()))
}

/// Lock a custom scope for a definition or state change.
async fn lock_custom_scope(
    txn: &DatabaseTransaction,
    oid: ScopeOid,
    expected_version: Uuid,
) -> Result<scope::Model, AuthorizationRepositoryError> {
    let scope = find_by_oid(oid)
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(AuthorizationEntityKind::Scope))?;
    if scope.built_in {
        return Err(AuthorizationRepositoryError::Protected(
            AuthorizationProtectedKind::BuiltInScope,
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
) -> Result<LocalizedMetadata, AuthorizationRepositoryError> {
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

/// `model` as a scope, reading its resource on `connection`.
pub(crate) async fn load_record<C: ConnectionTrait>(
    connection: &C,
    model: scope::Model,
) -> Result<Scope, AuthorizationRepositoryError> {
    let resources = resource_oids(connection, [&model]).await?;
    to_record(model, &resources)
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
        select = select.filter(scope::Column::ResourceId.in_subquery(resource_id_of(resource_oid)));
    }
    if let Some(role_oid) = filter.role_oid {
        select = select.filter(
            scope::Column::Id.in_subquery(
                role_permission::Entity::find()
                    .select_only()
                    .column(role_permission::Column::ScopeId)
                    .inner_join(role::Entity)
                    .filter(role::Column::Oid.eq(role_oid.as_uuid()))
                    .into_query(),
            ),
        );
    }
    select
}

impl PgResourceRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "scope.count"))]
    pub(crate) async fn scope_count(
        &self,
        filter: ScopeFilter,
    ) -> Result<u64, AuthorizationRepositoryError> {
        filtered(&filter).count(&self.db).await.map_err(storage)
    }

    pub(crate) async fn scope_find(
        &self,
        oid: ScopeOid,
    ) -> Result<Option<Scope>, AuthorizationRepositoryError> {
        match find_by_oid(oid).one(&self.db).await.map_err(storage)? {
            Some(model) => load_record(&self.db, model).await.map(Some),
            None => Ok(None),
        }
    }

    pub(crate) async fn scope_list(
        &self,
        query: ScopeQuery,
    ) -> Result<Page<Scope>, AuthorizationRepositoryError> {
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
        let resources = resource_oids(&self.db, &models).await?;
        KeysetRows::from_fetched(&query.window, models).into_page(|model| {
            let id = model.id;
            let item = to_record(model, &resources)?;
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
    ) -> Result<Scope, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let code = PermissionCode::parse(command.code.as_str()).map_err(|_| {
            AuthorizationRepositoryError::InvalidPermissionCode {
                code: command.code.clone(),
            }
        })?;
        let code = code.as_str().to_owned();
        validate_business_scope_reference(&code).map_err(|_| {
            AuthorizationRepositoryError::ScopeNotBusiness {
                scope: code.clone(),
            }
        })?;
        let resource = resource::Entity::find()
            .filter(resource::Column::Oid.eq(command.resource_oid.as_uuid()))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(AuthorizationEntityKind::Resource))?;
        if resource.uri == API_RESOURCE {
            return Err(AuthorizationRepositoryError::Protected(
                AuthorizationProtectedKind::ReservedResource,
            ));
        }
        let metadata = scope_metadata(command.names, command.descriptions)?;
        let (names, descriptions) = localized::encode_metadata(&metadata);
        let inserted = scope::Entity::insert(scope::ActiveModel {
            oid: Set(command.scope_oid.as_uuid()),
            resource_id: Set(Some(resource.id)),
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
            return Err(AuthorizationRepositoryError::Duplicate(
                AuthorizationDuplicateKind::ScopeCode,
            ));
        }
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::ScopeCreate, command.scope_oid.as_uuid()),
        )
        .await?;
        let scope = find_by_oid(command.scope_oid)
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(AuthorizationEntityKind::Scope))?;
        let record = load_record(&txn, scope).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn scope_update(
        &self,
        command: UpdateScopeTransaction,
    ) -> Result<Scope, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let scope = lock_custom_scope(&txn, command.scope_oid, command.expected_version).await?;
        let current = load_record(&txn, scope.clone()).await?;
        if command.name.is_none()
            && command.names.is_none()
            && command.description.is_none()
            && command.descriptions.is_none()
        {
            return Err(AuthorizationRepositoryError::EmptyUpdate);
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
            .localized(&current.metadata(), &metadata);
        let mut active = renewed(scope);
        active.name = Set(name);
        active.names = Set(names);
        active.description = Set(description);
        active.descriptions = Set(descriptions);
        let scope = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::ScopeUpdate, command.scope_oid.as_uuid())
                .changes(changes),
        )
        .await?;
        let record = load_record(&txn, scope).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn scope_set_enabled(
        &self,
        command: ScopeStateTransaction,
        enabled: bool,
    ) -> Result<Scope, AuthorizationRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &command.authority, ManagementScope::ScopesWrite, None).await?;
        let scope = lock_custom_scope(&txn, command.scope_oid, command.expected_version).await?;
        if scope.enabled == enabled {
            let record = load_record(&txn, scope).await?;
            txn.commit().await.map_err(storage)?;
            return Ok(record);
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
                command.scope_oid.as_uuid(),
            ),
        )
        .await?;
        let record = load_record(&txn, scope).await?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        authorization::{
            ActorContext, AuthorizationProtectedKind, AuthorizationRepositoryError,
            CreateScopeTransaction, ManagementAuthority, ManagementScope, RequestId, ResourceOid,
            ScopeOid, trusted_built_in_permission_oid,
        },
        protocol::API_RESOURCE,
    };
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
    use std::collections::{BTreeMap, BTreeSet};
    use uuid::Uuid;

    use crate::database::{entity::resource, repository::authorization::PgResourceRepository};

    #[tokio::test]
    async fn scope_create_rejects_reserved_graphql_api_resource() {
        let now = Timestamp::now();
        let client_oid = Uuid::new_v4();
        let resource_oid = Uuid::new_v4();
        let reserved_resource = resource::Model {
            id: 1,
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

        let repo = PgResourceRepository::new(db);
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
                scope_oid: ScopeOid::generate(),
                resource_oid: ResourceOid::from_uuid(resource_oid),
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
            AuthorizationRepositoryError::Protected(AuthorizationProtectedKind::ReservedResource)
        ));
    }
}
