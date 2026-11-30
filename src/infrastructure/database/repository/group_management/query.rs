//! Read and page queries for groups, memberships and group roles.

use chrono::{DateTime, FixedOffset};
use identity_application::rbac::{
    AccountGroupQuery, AccountGroupRecord, GroupEntityKind, GroupFilter,
    GroupManagementRepositoryError, GroupMembershipQuery, GroupMembershipRecord, GroupOrder,
    GroupQuery, GroupRecord, GroupRoleOrder, GroupRoleQuery, GroupRoleRecord,
};
use identity_domain::{
    pagination::{Page, PageItem, SortKey},
    rbac::{GroupMembershipOid, GroupOid, GroupRoleOid, RoleOid},
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, FromQueryResult,
    JoinType, PaginatorTrait, QueryFilter, QuerySelect, QueryTrait, RelationTrait,
    sea_query::{Expr, ExprTrait},
};
use uuid::Uuid;

use super::{
    GroupManagementRepositoryImpl,
    support::{corrupt, not_found, parse_localized, storage},
};
use crate::database::{
    entity::{group_membership, group_role, role, user, user_group},
    repository::{
        authorization_graph::{live_group, live_group_role, live_membership},
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        sql_support::{contains_text, utc},
    },
};

/// Table alias of the user who granted a relation.
const GRANTER: &str = "granter";

pub(crate) fn to_record(
    model: user_group::Model,
) -> Result<GroupRecord, GroupManagementRepositoryError> {
    Ok(GroupRecord {
        oid: GroupOid(model.oid),
        built_in: model.built_in,
        name: model.name,
        description: model.description,
        names: parse_localized(model.names)?,
        descriptions: parse_localized(model.descriptions)?,
        enabled: model.enabled,
        version: model.version,
        created_at: utc(model.created_at),
        updated_at: model.updated_at.map(utc),
    })
}

/// A membership or group-role row with the identities it relates.
#[derive(FromQueryResult)]
struct RelationRow {
    id: i64,
    oid: Uuid,
    group_oid: Uuid,
    target_oid: Uuid,
    granted_by_user_oid: Option<Uuid>,
    reason: String,
    enabled: bool,
    revoked_at: Option<DateTime<FixedOffset>>,
    version: Uuid,
    created_at: DateTime<FixedOffset>,
    updated_at: Option<DateTime<FixedOffset>>,
    role_name: Option<String>,
}

impl RelationRow {
    fn memberships() -> sea_orm::Select<group_membership::Entity> {
        group_membership::Entity::find()
            .column_as(user_group::Column::Oid, "group_oid")
            .column_as(user::Column::Oid, "target_oid")
            .column_as(
                Expr::col((GRANTER, user::Column::Oid)),
                "granted_by_user_oid",
            )
            .inner_join(user_group::Entity)
            .inner_join(user::Entity)
            .join_as(
                JoinType::LeftJoin,
                group_membership::Relation::GrantedBy.def(),
                GRANTER,
            )
            .filter(user_group::Column::DeletedAt.is_null())
    }

    fn roles() -> sea_orm::Select<group_role::Entity> {
        group_role::Entity::find()
            .column_as(user_group::Column::Oid, "group_oid")
            .column_as(role::Column::Oid, "target_oid")
            .column_as(role::Column::Name, "role_name")
            .column_as(
                Expr::col((GRANTER, user::Column::Oid)),
                "granted_by_user_oid",
            )
            .inner_join(user_group::Entity)
            .inner_join(role::Entity)
            .join_as(
                JoinType::LeftJoin,
                group_role::Relation::GrantedBy.def(),
                GRANTER,
            )
            .filter(user_group::Column::DeletedAt.is_null())
    }

    fn into_membership(self) -> GroupMembershipRecord {
        GroupMembershipRecord {
            oid: GroupMembershipOid(self.oid),
            group_oid: GroupOid(self.group_oid),
            user_oid: UserOid(self.target_oid),
            granted_by_user_oid: self.granted_by_user_oid.map(UserOid),
            reason: self.reason,
            enabled: self.enabled,
            revoked_at: self.revoked_at.map(utc),
            version: self.version,
            created_at: utc(self.created_at),
            updated_at: self.updated_at.map(utc),
        }
    }

    fn into_role(self) -> GroupRoleRecord {
        GroupRoleRecord {
            oid: GroupRoleOid(self.oid),
            group_oid: GroupOid(self.group_oid),
            role_oid: RoleOid(self.target_oid),
            granted_by_user_oid: self.granted_by_user_oid.map(UserOid),
            reason: self.reason,
            enabled: self.enabled,
            revoked_at: self.revoked_at.map(utc),
            version: self.version,
            created_at: utc(self.created_at),
            updated_at: self.updated_at.map(utc),
        }
    }
}

fn find_by_oid(oid: GroupOid) -> sea_orm::Select<user_group::Entity> {
    user_group::Entity::find()
        .filter(user_group::Column::Oid.eq(Uuid::from(oid)))
        .filter(user_group::Column::DeletedAt.is_null())
}

pub(crate) async fn load_membership_by_oid<C: ConnectionTrait>(
    db: &C,
    oid: GroupMembershipOid,
) -> Result<GroupMembershipRecord, GroupManagementRepositoryError> {
    RelationRow::memberships()
        .filter(group_membership::Column::Oid.eq(Uuid::from(oid)))
        .into_model::<RelationRow>()
        .one(db)
        .await
        .map_err(storage)?
        .map(RelationRow::into_membership)
        .ok_or_else(|| not_found(GroupEntityKind::Membership))
}

/// Lock an existing group row for a change.
pub(crate) async fn lock_group(
    txn: &DatabaseTransaction,
    oid: GroupOid,
) -> Result<user_group::Model, GroupManagementRepositoryError> {
    find_by_oid(oid)
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(GroupEntityKind::Group))
}

fn filtered(filter: &GroupFilter) -> sea_orm::Select<user_group::Entity> {
    let mut select = user_group::Entity::find().filter(user_group::Column::DeletedAt.is_null());
    if let Some(term) = &filter.query {
        let column = |column| Expr::col((user_group::Entity, column));
        select = select.filter(
            Condition::any()
                .add(contains_text(column(user_group::Column::Name), term))
                .add(contains_text(column(user_group::Column::Description), term))
                .add(contains_text(
                    column(user_group::Column::Names).cast_as("text"),
                    term,
                ))
                .add(contains_text(
                    column(user_group::Column::Descriptions).cast_as("text"),
                    term,
                )),
        );
    }
    if let Some(enabled) = filter.enabled {
        select = select.filter(user_group::Column::Enabled.eq(enabled));
    }
    if let Some(built_in) = filter.built_in {
        select = select.filter(user_group::Column::BuiltIn.eq(built_in));
    }
    if let Some(user_oid) = filter.user_oid {
        select = select.filter(
            user_group::Column::Id.in_subquery(
                group_membership::Entity::find()
                    .select_only()
                    .column(group_membership::Column::GroupId)
                    .inner_join(user::Entity)
                    .filter(live_membership())
                    .filter(user::Column::Oid.eq(Uuid::from(user_oid)))
                    .into_query(),
            ),
        );
    }
    if let Some(role_oid) = filter.role_oid {
        select = select.filter(
            user_group::Column::Id.in_subquery(
                group_role::Entity::find()
                    .select_only()
                    .column(group_role::Column::GroupId)
                    .inner_join(role::Entity)
                    .filter(live_group_role())
                    .filter(role::Column::Oid.eq(Uuid::from(role_oid)))
                    .into_query(),
            ),
        );
    }
    select
}

/// Live memberships of an enabled account in live groups.
fn account_memberships(user_oid: UserOid) -> sea_orm::Select<group_membership::Entity> {
    group_membership::Entity::find()
        .inner_join(user::Entity)
        .inner_join(user_group::Entity)
        .filter(user::Column::Oid.eq(Uuid::from(user_oid)))
        .filter(user::Column::Enabled.eq(true))
        .filter(live_membership())
        .filter(live_group())
}

impl GroupManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "group.count"))]
    pub(crate) async fn group_count(
        &self,
        filter: GroupFilter,
    ) -> Result<u64, GroupManagementRepositoryError> {
        filtered(&filter).count(&self.db).await.map_err(storage)
    }

    pub(crate) async fn group_find(
        &self,
        oid: GroupOid,
    ) -> Result<Option<GroupRecord>, GroupManagementRepositoryError> {
        find_by_oid(oid)
            .one(&self.db)
            .await
            .map_err(storage)?
            .map(to_record)
            .transpose()
    }

    pub(crate) async fn groups_find(
        &self,
        oids: Vec<GroupOid>,
    ) -> Result<Vec<GroupRecord>, GroupManagementRepositoryError> {
        if oids.is_empty() {
            return Ok(Vec::new());
        }
        user_group::Entity::find()
            .filter(user_group::Column::Oid.is_in(oids.into_iter().map(Uuid::from)))
            .filter(user_group::Column::DeletedAt.is_null())
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(to_record)
            .collect()
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "account_groups.count"))]
    pub(crate) async fn account_group_count(
        &self,
        user_oid: UserOid,
    ) -> Result<u64, GroupManagementRepositoryError> {
        account_memberships(user_oid)
            .count(&self.db)
            .await
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "account_groups.list"))]
    pub(crate) async fn account_group_list(
        &self,
        query: AccountGroupQuery,
    ) -> Result<Page<AccountGroupRecord>, GroupManagementRepositoryError> {
        let column = match query.order {
            GroupOrder::CreatedAtAsc | GroupOrder::CreatedAtDesc => {
                group_membership::Column::CreatedAt
            }
        };
        let order = KeysetOrder::new(
            (group_membership::Entity, column),
            (group_membership::Entity, group_membership::Column::Id),
            query.order.is_descending(),
        );
        let rows = account_memberships(query.user_oid)
            .select_also(user_group::Entity)
            .keyset(&order, &query.window)
            .map_err(storage)?
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|(membership, group)| {
            let joined_at = utc(membership.created_at);
            let group = to_record(group.ok_or_else(corrupt)?)?;
            Ok(PageItem {
                cursor: SortKey::created_at_id(joined_at, membership.id),
                item: AccountGroupRecord { group, joined_at },
            })
        })
    }

    pub(crate) async fn group_list(
        &self,
        query: GroupQuery,
    ) -> Result<Page<GroupRecord>, GroupManagementRepositoryError> {
        let column = match query.order {
            GroupOrder::CreatedAtAsc | GroupOrder::CreatedAtDesc => user_group::Column::CreatedAt,
        };
        let order = KeysetOrder::new(
            (user_group::Entity, column),
            (user_group::Entity, user_group::Column::Id),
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
                GroupOrder::CreatedAtAsc | GroupOrder::CreatedAtDesc => {
                    SortKey::created_at_id(item.created_at, id)
                }
            };
            Ok(PageItem { cursor, item })
        })
    }

    pub(crate) async fn membership_list(
        &self,
        query: GroupMembershipQuery,
    ) -> Result<Page<GroupMembershipRecord>, GroupManagementRepositoryError> {
        let mut select = RelationRow::memberships()
            .filter(user_group::Column::Oid.eq(Uuid::from(query.group_oid)));
        if let Some(enabled) = query.filter.enabled {
            select = select.filter(group_membership::Column::Enabled.eq(enabled));
        }
        if let Some(user_oid) = query.filter.user_oid {
            select = select.filter(user::Column::Oid.eq(Uuid::from(user_oid)));
        }
        let order = KeysetOrder::new(
            (
                group_membership::Entity,
                group_membership::Column::CreatedAt,
            ),
            (group_membership::Entity, group_membership::Column::Id),
            query.order.is_descending(),
        );
        let rows = select
            .keyset(&order, &query.window)
            .map_err(storage)?
            .into_model::<RelationRow>()
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let id = row.id;
            let item = row.into_membership();
            Ok(PageItem {
                cursor: SortKey::created_at_id(item.created_at, id),
                item,
            })
        })
    }

    pub(crate) async fn role_list(
        &self,
        query: GroupRoleQuery,
    ) -> Result<Page<GroupRoleRecord>, GroupManagementRepositoryError> {
        let mut select =
            RelationRow::roles().filter(user_group::Column::Oid.eq(Uuid::from(query.group_oid)));
        if let Some(enabled) = query.filter.enabled {
            select = select.filter(group_role::Column::Enabled.eq(enabled));
        }
        if let Some(role_oid) = query.filter.role_oid {
            select = select.filter(role::Column::Oid.eq(Uuid::from(role_oid)));
        }
        let tie = (group_role::Entity, group_role::Column::Id);
        let descending = query.order.is_descending();
        let order = match query.order {
            GroupRoleOrder::CreatedAtAsc | GroupRoleOrder::CreatedAtDesc => KeysetOrder::new(
                (group_role::Entity, group_role::Column::CreatedAt),
                tie,
                descending,
            ),
            GroupRoleOrder::RoleNameAsc | GroupRoleOrder::RoleNameDesc => {
                KeysetOrder::new((role::Entity, role::Column::Name), tie, descending)
            }
        };
        let rows = select
            .keyset(&order, &query.window)
            .map_err(storage)?
            .into_model::<RelationRow>()
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|mut row| {
            let id = row.id;
            let role_name = row.role_name.take();
            let item = row.into_role();
            let cursor = match query.order {
                GroupRoleOrder::CreatedAtAsc | GroupRoleOrder::CreatedAtDesc => {
                    SortKey::created_at_id(item.created_at, id)
                }
                GroupRoleOrder::RoleNameAsc | GroupRoleOrder::RoleNameDesc => {
                    SortKey::text_id(role_name.ok_or_else(corrupt)?, id)
                }
            };
            Ok(PageItem { cursor, item })
        })
    }
}
