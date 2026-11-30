//! User-role binding persistence and effective-permission projection.

use std::collections::BTreeMap;

use chrono::{DateTime, FixedOffset};
use identity_application::rbac::{
    AccountPermissionQuery, AccountPermissionRecord, AccountRoleGrant, AccountRoleQuery,
    AssignUserRolesTransaction, AuthorizationSource, EffectiveGroupPermissionSourceRecord,
    EffectivePermissionPageData, EffectivePermissionQuery, EffectivePermissionRecord,
    EffectivePermissionSourceRecord, InheritedUserRoleRecord, RbacEntityKind,
    RbacManagementRepositoryError, RevokeUserRolesTransaction, UserRoleGrant,
    UserRoleGrantPageData, UserRoleGrantQuery, UserRoleMutationResult, UserRolePageData,
    UserRoleQuery, UserRoleRecord,
};
use identity_domain::{
    audit::{AuditAction, AuditField, AuditRecord, AuditRef},
    authorization::ManagementScope,
    openid_connect::API_RESOURCE,
    pagination::{Page, PageItem, SortKey, VersionedPage},
    rbac,
    rbac::{
        GroupMembershipOid, GroupOid, GroupRoleOid, ResourceOid, ResourcePermissionOid, RoleOid,
        UserRoleOid,
    },
    user::UserOid,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait,
    FromQueryResult, JoinType, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait,
    RelationTrait, Set, TransactionTrait,
    sea_query::{Alias, Asterisk, Expr, ExprTrait, Func, Query, SelectStatement, UnionType},
};
use uuid::Uuid;

use super::{
    RbacManagementRepositoryImpl, delegation,
    support::{corrupt, not_found, parse_localized_metadata, storage},
};
use crate::database::{
    entity::{
        group_membership, group_role, resource, role, role_permission, scope, user, user_group,
        user_role,
    },
    repository::{
        authorization_graph::{
            LockedRole, actor_user_id, direct_role_ids, enabled_user_id, granted_scope_ids,
            group_role_ids, live_group, live_group_role, live_membership, live_user_role,
            user_id_by_oid, user_version,
        },
        authorization_lifecycle,
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        management_authority::{append_guarded_audit, recheck_authority},
        sql_support::{begin_snapshot, utc},
    },
};

mod reads;
mod writes;

/// Table alias of the user who granted a binding.
const GRANTER: &str = "granter";

#[derive(FromQueryResult)]
struct BindingRow {
    id: i64,
    oid: Uuid,
    user_oid: Uuid,
    role_oid: Uuid,
    granted_by_user_oid: Option<Uuid>,
    reason: String,
    enabled: bool,
    revoked_at: Option<DateTime<FixedOffset>>,
    version: Uuid,
    user_version: Uuid,
    created_at: DateTime<FixedOffset>,
    updated_at: Option<DateTime<FixedOffset>>,
}

impl BindingRow {
    fn select() -> sea_orm::Select<user_role::Entity> {
        user_role::Entity::find()
            .column_as(user::Column::Oid, "user_oid")
            .column_as(user::Column::Version, "user_version")
            .column_as(role::Column::Oid, "role_oid")
            .column_as(
                Expr::col((GRANTER, user::Column::Oid)),
                "granted_by_user_oid",
            )
            .inner_join(user::Entity)
            .inner_join(role::Entity)
            .join_as(
                JoinType::LeftJoin,
                user_role::Relation::GrantedBy.def(),
                GRANTER,
            )
    }

    fn into_record(self) -> UserRoleRecord {
        UserRoleRecord {
            oid: UserRoleOid(self.oid),
            user_oid: UserOid(self.user_oid),
            role_oid: RoleOid(self.role_oid),
            granted_by_user_oid: self.granted_by_user_oid.map(UserOid),
            reason: self.reason,
            enabled: self.enabled,
            revoked_at: self.revoked_at.map(utc),
            version: self.version,
            user_version: self.user_version,
            created_at: utc(self.created_at),
            updated_at: self.updated_at.map(utc),
        }
    }
}

/// Scopes one user holds through live roles from the requested source.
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

/// Scope rows matching the compiled management catalog. A database flag alone
/// never creates a management capability.
fn trusted_management_scope() -> Condition {
    Condition::all().add(scope::Column::BuiltIn.eq(true)).add(
        ManagementScope::ALL
            .into_iter()
            .fold(Condition::any(), |any, scope| {
                any.add(
                    Condition::all()
                        .add(scope::Column::Oid.eq(rbac::built_in_permission_oid(scope).0))
                        .add(scope::Column::Code.eq(scope.name())),
                )
            }),
    )
}

/// Permissions of one resource an enabled user effectively holds.
fn effective_permissions(
    user_id: i64,
    resource: &resource::Model,
    source: Option<AuthorizationSource>,
) -> sea_orm::Select<scope::Entity> {
    let mut select = scope::Entity::find()
        .filter(scope::Column::ResourceId.eq(resource.oid))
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

/// Permissions an account holds across enabled resources.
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
        select = select.filter(scope::Column::ResourceId.eq(Uuid::from(resource_oid)));
    }
    select
}

const DIRECT_GRANT: &str = "direct";
const GROUP_GRANT: &str = "group";

/// One role a user holds, from a direct binding or a group path.
#[derive(FromQueryResult)]
struct GrantRow {
    kind: String,
    tie_oid: Uuid,
    granted_at: DateTime<FixedOffset>,
    role_oid: Uuid,
    granted_by_user_oid: Option<Uuid>,
    reason: Option<String>,
    enabled: Option<bool>,
    revoked_at: Option<DateTime<FixedOffset>>,
    version: Option<Uuid>,
    updated_at: Option<DateTime<FixedOffset>>,
    group_oid: Option<Uuid>,
    membership_oid: Option<Uuid>,
}

impl GrantRow {
    const TABLE: &'static str = "grant";

    /// Direct bindings matching `condition`, projected to the grant columns.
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

    /// Roles held through a live membership in a live group with a live role
    /// binding, projected to the grant columns.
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

    /// All rows of the given sources, or `None` when every source is excluded.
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
    ) -> Result<Vec<Self>, RbacManagementRepositoryError> {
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

/// Live membership → group → role-binding paths of one user.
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
) -> Result<BTreeMap<i64, Vec<EffectivePermissionSourceRecord>>, RbacManagementRepositoryError> {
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
            .push(EffectivePermissionSourceRecord {
                user_role_oid: UserRoleOid(user_role_oid),
                role_oid: RoleOid(role_oid),
            });
    }
    Ok(sources)
}

async fn group_permission_sources(
    txn: &DatabaseTransaction,
    user_id: i64,
    permission_ids: &[i64],
) -> Result<BTreeMap<i64, Vec<EffectiveGroupPermissionSourceRecord>>, RbacManagementRepositoryError>
{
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
            .push(EffectiveGroupPermissionSourceRecord {
                group_oid: GroupOid(group_oid),
                membership_oid: GroupMembershipOid(membership_oid),
                group_role_oid: GroupRoleOid(group_role_oid),
                role_oid: RoleOid(role_oid),
            });
    }
    Ok(sources)
}
