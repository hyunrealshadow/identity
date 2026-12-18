//! Cross-aggregate effective permission, user-role grant, and account
//! access projections.

use std::collections::BTreeMap;

use identity_domain::{
    authorization::{
        AccountPermission, AccountPermissionQuery, AccountRoleGrant, AccountRoleQuery,
        AuthorityQueryError, AuthorizationSource, AuthorizationVersion, EffectiveGroupSource,
        EffectivePermission, EffectivePermissionPageData, EffectivePermissionQuery,
        EffectivePermissionSource, GroupMembershipOid, GroupOid, GroupRoleOid, InheritedUserRole,
        ManagementScope, ResourceOid, RoleOid, ScopeOid, UserRole, UserRoleGrant,
        UserRoleGrantPageData, UserRoleGrantQuery, UserRoleOid, built_in_permission_oid,
    },
    pagination::{Page, PageItem, SortKey, VersionedPage},
    protocol::API_RESOURCE,
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, FromQueryResult,
    JoinType, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, RelationTrait,
    sea_query::{Alias, Asterisk, Expr, ExprTrait, Func, Query, SelectStatement, UnionType},
};
use uuid::Uuid;

use super::{PgAuthorityQueryRepository, corrupt, storage};
use crate::database::repository::authorization::support::resource_id_of;
use crate::database::{
    entity::{
        group_membership, group_role, resource, role, role_permission, scope, user, user_group,
        user_role,
    },
    repository::{
        authorization::graph::{
            direct_role_ids, enabled_user_id, granted_scope_ids, group_role_ids, live_group,
            live_group_role, live_membership, live_user_role, user_id_by_oid, user_version,
        },
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        localized,
        sql_support::{begin_snapshot, utc},
    },
    timestamp::DbTimestamp,
};

const GRANTER: &str = "granter";
const DIRECT_GRANT: &str = "direct";
const GROUP_GRANT: &str = "group";

fn permission_order(descending: bool) -> KeysetOrder {
    KeysetOrder::new(
        (scope::Entity, scope::Column::Code),
        (scope::Entity, scope::Column::Id),
        descending,
    )
}

fn effective_scope(user_id: i64, source: Option<AuthorizationSource>) -> Condition {
    let granted_by = |role_ids| scope::Column::Id.in_subquery(granted_scope_ids(role_ids));
    let mut sources = Condition::any();
    if source != Some(AuthorizationSource::Group) {
        sources = sources.add(granted_by(direct_role_ids(user_id)));
    }
    if source != Some(AuthorizationSource::Direct) {
        sources = sources.add(granted_by(group_role_ids(user_id)));
    }
    sources
}

fn trusted_management_scope() -> Condition {
    Condition::all().add(scope::Column::BuiltIn.eq(true)).add(
        ManagementScope::ALL
            .into_iter()
            .fold(Condition::any(), |any, scope| {
                any.add(
                    Condition::all()
                        .add(scope::Column::Oid.eq(built_in_permission_oid(scope).as_uuid()))
                        .add(scope::Column::Code.eq(scope.name())),
                )
            }),
    )
}

fn effective_permissions(
    user_id: i64,
    resource: &resource::Model,
    source: Option<AuthorizationSource>,
) -> sea_orm::Select<scope::Entity> {
    let mut select = scope::Entity::find()
        .filter(scope::Column::ResourceId.eq(resource.id))
        .filter(scope::Column::Enabled.eq(true))
        .filter(effective_scope(user_id, source))
        .filter(Expr::exists(
            user::Entity::find_by_id(user_id)
                .filter(user::Column::Enabled.eq(true))
                .select_only()
                .column(user::Column::Id)
                .into_query(),
        ));
    if resource.uri == API_RESOURCE {
        select = select.filter(trusted_management_scope());
    }
    select
}

fn account_permissions(
    user_id: i64,
    resource_oid: Option<ResourceOid>,
    source: Option<AuthorizationSource>,
) -> sea_orm::Select<scope::Entity> {
    let mut select = scope::Entity::find()
        .inner_join(resource::Entity)
        .filter(resource::Column::Enabled.eq(true))
        .filter(scope::Column::Enabled.eq(true))
        .filter(
            Condition::any()
                .add(resource::Column::Uri.ne(API_RESOURCE))
                .add(trusted_management_scope()),
        )
        .filter(effective_scope(user_id, source));
    if let Some(resource_oid) = resource_oid {
        select = select.filter(scope::Column::ResourceId.in_subquery(resource_id_of(resource_oid)));
    }
    select
}

#[derive(FromQueryResult)]
struct GrantRow {
    kind: String,
    tie_oid: Uuid,
    granted_at: DbTimestamp,
    role_oid: Uuid,
    granted_by_user_oid: Option<Uuid>,
    reason: Option<String>,
    enabled: Option<bool>,
    revoked_at: Option<DbTimestamp>,
    version: Option<Uuid>,
    updated_at: Option<DbTimestamp>,
    group_oid: Option<Uuid>,
    membership_oid: Option<Uuid>,
}

impl GrantRow {
    const TABLE: &'static str = "grant";

    fn direct(user_id: i64, condition: Condition) -> SelectStatement {
        user_role::Entity::find()
            .select_only()
            .expr_as(text(DIRECT_GRANT), "kind")
            .column_as(user_role::Column::Oid, "tie_oid")
            .column_as(user_role::Column::CreatedAt, "granted_at")
            .column_as(role::Column::Oid, "role_oid")
            .column_as(
                Expr::col((GRANTER, user::Column::Oid)),
                "granted_by_user_oid",
            )
            .column(user_role::Column::Reason)
            .column(user_role::Column::Enabled)
            .column(user_role::Column::RevokedAt)
            .column(user_role::Column::Version)
            .column(user_role::Column::UpdatedAt)
            .expr_as(null("uuid"), "group_oid")
            .expr_as(null("uuid"), "membership_oid")
            .inner_join(role::Entity)
            .join_as(
                JoinType::LeftJoin,
                user_role::Relation::GrantedBy.def(),
                GRANTER,
            )
            .filter(user_role::Column::UserId.eq(user_id))
            .filter(condition)
            .into_query()
    }

    fn group(user_id: i64, condition: Condition) -> SelectStatement {
        let granted_at = Func::greatest([
            Expr::col((
                group_membership::Entity,
                group_membership::Column::CreatedAt,
            )),
            Expr::col((group_role::Entity, group_role::Column::CreatedAt)),
        ]);
        group_paths(user_id)
            .select_only()
            .expr_as(text(GROUP_GRANT), "kind")
            .column_as(group_role::Column::Oid, "tie_oid")
            .expr_as(granted_at, "granted_at")
            .column_as(role::Column::Oid, "role_oid")
            .expr_as(null("uuid"), "granted_by_user_oid")
            .expr_as(null("text"), "reason")
            .expr_as(null("boolean"), "enabled")
            .expr_as(null("timestamptz"), "revoked_at")
            .expr_as(null("uuid"), "version")
            .expr_as(null("timestamptz"), "updated_at")
            .column_as(user_group::Column::Oid, "group_oid")
            .column_as(group_membership::Column::Oid, "membership_oid")
            .filter(condition)
            .into_query()
    }

    fn union(parts: impl IntoIterator<Item = SelectStatement>) -> Option<SelectStatement> {
        let mut parts = parts.into_iter();
        let mut first = parts.next()?;
        for part in parts {
            first.union(UnionType::All, part);
        }
        Some(
            Query::select()
                .column(Asterisk)
                .from_subquery(first, Self::TABLE)
                .to_owned(),
        )
    }

    fn order(descending: bool) -> KeysetOrder {
        KeysetOrder::new(
            (Self::TABLE, "granted_at"),
            (Self::TABLE, "tie_oid"),
            descending,
        )
    }

    async fn all<C: ConnectionTrait>(
        db: &C,
        select: &SelectStatement,
    ) -> Result<Vec<Self>, AuthorityQueryError> {
        db.query_all(select)
            .await
            .map_err(storage)?
            .iter()
            .map(|row| Self::from_query_result(row, "").map_err(storage))
            .collect()
    }

    fn cursor(&self) -> SortKey {
        SortKey::created_at_oid(utc(self.granted_at), self.tie_oid)
    }
}

fn group_paths(user_id: i64) -> sea_orm::Select<group_role::Entity> {
    group_role::Entity::find()
        .inner_join(role::Entity)
        .inner_join(user_group::Entity)
        .join(
            JoinType::InnerJoin,
            group_membership::Relation::Group.def().rev(),
        )
        .filter(group_membership::Column::UserId.eq(user_id))
        .filter(live_membership())
        .filter(live_group())
        .filter(live_group_role())
}

fn text(value: &str) -> Expr {
    Expr::val(value).cast_as("text")
}

fn null(type_name: &'static str) -> Expr {
    Expr::val(Option::<String>::None).cast_as(Alias::new(type_name))
}

async fn direct_permission_sources(
    txn: &DatabaseTransaction,
    user_id: i64,
    permission_ids: &[i64],
) -> Result<BTreeMap<i64, Vec<EffectivePermissionSource>>, AuthorityQueryError> {
    if permission_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = user_role::Entity::find()
        .select_only()
        .column(role_permission::Column::ScopeId)
        .column(user_role::Column::Oid)
        .column(role::Column::Oid)
        .inner_join(role::Entity)
        .join(
            JoinType::InnerJoin,
            role_permission::Relation::Role.def().rev(),
        )
        .filter(user_role::Column::UserId.eq(user_id))
        .filter(live_user_role())
        .filter(role::Column::Enabled.eq(true))
        .filter(role_permission::Column::ScopeId.is_in(permission_ids.iter().copied()))
        .order_by_asc(role::Column::Oid)
        .order_by_asc(user_role::Column::Oid)
        .into_tuple::<(i64, Uuid, Uuid)>()
        .all(txn)
        .await
        .map_err(storage)?;
    let mut sources: BTreeMap<i64, Vec<_>> = BTreeMap::new();
    for (permission_id, user_role_oid, role_oid) in rows {
        sources
            .entry(permission_id)
            .or_default()
            .push(EffectivePermissionSource {
                user_role_oid: UserRoleOid::from_uuid(user_role_oid),
                role_oid: RoleOid::from_uuid(role_oid),
            });
    }
    Ok(sources)
}

async fn group_permission_sources(
    txn: &DatabaseTransaction,
    user_id: i64,
    permission_ids: &[i64],
) -> Result<BTreeMap<i64, Vec<EffectiveGroupSource>>, AuthorityQueryError> {
    if permission_ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = group_paths(user_id)
        .select_only()
        .column(role_permission::Column::ScopeId)
        .column(user_group::Column::Oid)
        .column(group_membership::Column::Oid)
        .column(group_role::Column::Oid)
        .column(role::Column::Oid)
        .join(
            JoinType::InnerJoin,
            role_permission::Relation::Role.def().rev(),
        )
        .filter(role::Column::Enabled.eq(true))
        .filter(role_permission::Column::ScopeId.is_in(permission_ids.iter().copied()))
        .order_by_asc(user_group::Column::Oid)
        .order_by_asc(group_membership::Column::Oid)
        .order_by_asc(group_role::Column::Oid)
        .into_tuple::<(i64, Uuid, Uuid, Uuid, Uuid)>()
        .all(txn)
        .await
        .map_err(storage)?;
    let mut sources: BTreeMap<i64, Vec<_>> = BTreeMap::new();
    for (permission_id, group_oid, membership_oid, group_role_oid, role_oid) in rows {
        sources
            .entry(permission_id)
            .or_default()
            .push(EffectiveGroupSource {
                group_oid: GroupOid::from_uuid(group_oid),
                membership_oid: GroupMembershipOid::from_uuid(membership_oid),
                group_role_oid: GroupRoleOid::from_uuid(group_role_oid),
                role_oid: RoleOid::from_uuid(role_oid),
            });
    }
    Ok(sources)
}

async fn require_user_id<C: ConnectionTrait>(
    db: &C,
    user_oid: UserOid,
) -> Result<i64, AuthorityQueryError> {
    user_id_by_oid(db, user_oid)
        .await
        .map_err(storage)?
        .ok_or(AuthorityQueryError::UserNotFound)
}

async fn require_resource<C: ConnectionTrait>(
    db: &C,
    resource_oid: ResourceOid,
) -> Result<resource::Model, AuthorityQueryError> {
    resource::Entity::find()
        .filter(resource::Column::Oid.eq(resource_oid.as_uuid()))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or(AuthorityQueryError::ResourceNotFound)
}

impl PgAuthorityQueryRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "user_role_grant_list"))]
    pub(super) async fn user_role_grant_list(
        &self,
        query: UserRoleGrantQuery,
    ) -> Result<UserRoleGrantPageData, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, query.user_oid).await?;
        let user_version = user_version(&txn, user_id).await.map_err(storage)?;
        let direct = (query.source != Some(AuthorizationSource::Group)).then(|| {
            let mut condition = Condition::all();
            if let Some(enabled) = query.enabled {
                condition = condition.add(user_role::Column::Enabled.eq(enabled));
            }
            GrantRow::direct(user_id, condition)
        });
        let group = (query.source != Some(AuthorizationSource::Direct)
            && query.enabled != Some(false))
        .then(|| GrantRow::group(user_id, Condition::all()));
        let Some(mut select) = GrantRow::union(direct.into_iter().chain(group)) else {
            txn.commit().await.map_err(storage)?;
            return Ok(VersionedPage {
                page: Page::empty(),
                user_version,
            });
        };
        GrantRow::order(query.order.is_descending())
            .apply(&mut select, &query.window)
            .map_err(storage)?;
        let rows = GrantRow::all(&txn, &select).await?;
        let page = KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let cursor = row.cursor();
            let created_at = utc(row.granted_at);
            let role_oid = RoleOid::from_uuid(row.role_oid);
            let item = match row.kind.as_str() {
                DIRECT_GRANT => UserRoleGrant::Direct(UserRole {
                    oid: UserRoleOid::from_uuid(row.tie_oid),
                    user_oid: query.user_oid,
                    role_oid,
                    granted_by_user_oid: row.granted_by_user_oid.map(UserOid::from_uuid),
                    reason: row.reason.ok_or_else(corrupt)?,
                    enabled: row.enabled.ok_or_else(corrupt)?,
                    revoked_at: row.revoked_at.map(utc),
                    version: AuthorizationVersion::from_uuid(row.version.ok_or_else(corrupt)?),
                    created_at,
                    updated_at: row.updated_at.map(utc),
                }),
                GROUP_GRANT => UserRoleGrant::Group(InheritedUserRole {
                    user_oid: query.user_oid,
                    role_oid,
                    group_oid: GroupOid::from_uuid(row.group_oid.ok_or_else(corrupt)?),
                    membership_oid: GroupMembershipOid::from_uuid(
                        row.membership_oid.ok_or_else(corrupt)?,
                    ),
                    group_role_oid: GroupRoleOid::from_uuid(row.tie_oid),
                    created_at,
                }),
                _ => return Err(corrupt()),
            };
            Ok(PageItem { cursor, item })
        })?;
        txn.commit().await.map_err(storage)?;
        Ok(VersionedPage { page, user_version })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "effective_permission_count"))]
    pub(super) async fn effective_count(
        &self,
        user_oid: UserOid,
        resource_oid: ResourceOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, user_oid).await?;
        let resource = require_resource(&txn, resource_oid).await?;
        let total = if resource.enabled {
            effective_permissions(user_id, &resource, source)
                .count(&txn)
                .await
                .map_err(storage)?
        } else {
            0
        };
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    pub(super) async fn effective_list(
        &self,
        query: EffectivePermissionQuery,
    ) -> Result<EffectivePermissionPageData, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, query.user_oid).await?;
        let user_version = user_version(&txn, user_id).await.map_err(storage)?;
        let resource = require_resource(&txn, query.resource_oid).await?;
        if !resource.enabled {
            txn.commit().await.map_err(storage)?;
            return Ok(VersionedPage {
                page: Page::empty(),
                user_version,
            });
        }
        let models = effective_permissions(user_id, &resource, query.source)
            .keyset(
                &permission_order(query.order.is_descending()),
                &query.window,
            )
            .map_err(storage)?
            .all(&txn)
            .await
            .map_err(storage)?;
        let (models, bounds) = KeysetRows::from_fetched(&query.window, models).take();
        let ids = models.iter().map(|model| model.id).collect::<Vec<_>>();
        let mut sources = direct_permission_sources(&txn, user_id, &ids).await?;
        let mut group_sources = group_permission_sources(&txn, user_id, &ids).await?;
        txn.commit().await.map_err(storage)?;
        let items = models
            .into_iter()
            .map(|model| PageItem {
                cursor: SortKey::text_id(model.code.clone(), model.id),
                item: EffectivePermission {
                    permission_oid: ScopeOid::from_uuid(model.oid),
                    resource_oid: ResourceOid::from_uuid(resource.oid),
                    scope: model.code.clone(),
                    code: model.code,
                    sources: sources.remove(&model.id).unwrap_or_default(),
                    group_sources: group_sources.remove(&model.id).unwrap_or_default(),
                },
            })
            .collect();
        Ok(VersionedPage {
            page: bounds.into_page(items),
            user_version,
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_roles.count"))]
    pub(super) async fn account_role_count(
        &self,
        user_oid: UserOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let Some(user_id) = enabled_user_id(&txn, user_oid).await.map_err(storage)? else {
            return Ok(0);
        };
        let mut total = 0;
        if source != Some(AuthorizationSource::Group) {
            total += user_role::Entity::find()
                .inner_join(role::Entity)
                .filter(user_role::Column::UserId.eq(user_id))
                .filter(live_user_role())
                .filter(role::Column::Enabled.eq(true))
                .count(&txn)
                .await
                .map_err(storage)?;
        }
        if source != Some(AuthorizationSource::Direct) {
            total += group_paths(user_id)
                .filter(role::Column::Enabled.eq(true))
                .count(&txn)
                .await
                .map_err(storage)?;
        }
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_roles.list"))]
    pub(super) async fn account_role_list(
        &self,
        query: AccountRoleQuery,
    ) -> Result<Page<AccountRoleGrant>, AuthorityQueryError> {
        let Some(user_id) = enabled_user_id(&self.db, query.user_oid)
            .await
            .map_err(storage)?
        else {
            return Ok(Page::empty());
        };
        let enabled_role = || Condition::all().add(role::Column::Enabled.eq(true));
        let direct = (query.source != Some(AuthorizationSource::Group))
            .then(|| GrantRow::direct(user_id, enabled_role().add(live_user_role())));
        let group = (query.source != Some(AuthorizationSource::Direct))
            .then(|| GrantRow::group(user_id, enabled_role()));
        let Some(mut select) = GrantRow::union(direct.into_iter().chain(group)) else {
            return Ok(Page::empty());
        };
        GrantRow::order(query.order.is_descending())
            .apply(&mut select, &query.window)
            .map_err(storage)?;
        let rows = GrantRow::all(&self.db, &select).await?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let cursor = row.cursor();
            let granted_at = utc(row.granted_at);
            let role_oid = RoleOid::from_uuid(row.role_oid);
            let item = match row.kind.as_str() {
                DIRECT_GRANT => AccountRoleGrant::Direct {
                    role_oid,
                    granted_at,
                },
                GROUP_GRANT => AccountRoleGrant::Group {
                    role_oid,
                    group_oid: GroupOid::from_uuid(row.group_oid.ok_or_else(corrupt)?),
                    granted_at,
                },
                _ => return Err(corrupt()),
            };
            Ok(PageItem { cursor, item })
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_permissions.count"))]
    pub(super) async fn account_permission_count(
        &self,
        user_oid: UserOid,
        resource_oid: Option<ResourceOid>,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let total = match enabled_user_id(&txn, user_oid).await.map_err(storage)? {
            Some(user_id) => account_permissions(user_id, resource_oid, source)
                .count(&txn)
                .await
                .map_err(storage)?,
            None => 0,
        };
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_permissions.list"))]
    pub(super) async fn account_permission_list(
        &self,
        query: AccountPermissionQuery,
    ) -> Result<Page<AccountPermission>, AuthorityQueryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let Some(user_id) = enabled_user_id(&txn, query.user_oid)
            .await
            .map_err(storage)?
        else {
            txn.commit().await.map_err(storage)?;
            return Ok(Page::empty());
        };
        let rows = account_permissions(user_id, query.resource_oid, query.source)
            .select_also(resource::Entity)
            .keyset(
                &permission_order(query.order.is_descending()),
                &query.window,
            )
            .map_err(storage)?
            .all(&txn)
            .await
            .map_err(storage)?;
        let (rows, bounds) = KeysetRows::from_fetched(&query.window, rows).take();
        let ids = rows.iter().map(|(scope, _)| scope.id).collect::<Vec<_>>();
        let mut sources = direct_permission_sources(&txn, user_id, &ids).await?;
        let mut group_sources = group_permission_sources(&txn, user_id, &ids).await?;
        txn.commit().await.map_err(storage)?;
        let items = rows
            .into_iter()
            .map(|(scope, resource)| {
                let resource = resource.ok_or_else(corrupt)?;
                let metadata = localized::decode_metadata(scope.names, scope.descriptions)
                    .map_err(|_| corrupt())?;
                Ok(PageItem {
                    cursor: SortKey::text_id(scope.code.clone(), scope.id),
                    item: AccountPermission {
                        permission_oid: ScopeOid::from_uuid(scope.oid),
                        resource_oid: ResourceOid::from_uuid(resource.oid),
                        resource_uri: resource.uri,
                        resource_name: resource.name,
                        scope: scope.code.clone(),
                        code: scope.code,
                        name: scope.name,
                        names: metadata.names,
                        description: scope.description,
                        descriptions: metadata.descriptions,
                        built_in: scope.built_in,
                        sources: sources.remove(&scope.id).unwrap_or_default(),
                        group_sources: group_sources.remove(&scope.id).unwrap_or_default(),
                    },
                })
            })
            .collect::<Result<_, AuthorityQueryError>>()?;
        Ok(bounds.into_page(items))
    }
}
