//! Direct user-role binding persistence.

use identity_domain::{
    audit::{AuditAction, AuditField, AuditRecord, AuditRef},
    authorization::{
        AssignUserRolesTransaction, AuthorizationEntityKind, AuthorizationRepositoryError,
        AuthorizationVersion, ManagementScope, RevokeUserRolesTransaction, RoleOid, UserRole,
        UserRoleMutationResult, UserRoleOid, UserRolePageData, UserRoleQuery,
    },
    pagination::{PageItem, SortKey, VersionedPage},
    user::UserOid,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseTransaction, EntityTrait,
    FromQueryResult, JoinType, QueryFilter, QuerySelect, RelationTrait, Set, TransactionTrait,
    sea_query::Expr,
};
use uuid::Uuid;

use super::PgRoleRepository;
use crate::database::{
    entity::{role, role_permission, user, user_role},
    repository::{
        authorization::{
            authority_guard::{append_guarded_audit, recheck_authority},
            delegation,
            graph::{
                LockedRole, actor_user_id, live_user_role, lock_roles, user_id_by_oid, user_version,
            },
            lifecycle,
            support::{not_found, storage},
        },
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        sql_support::{begin_snapshot, utc},
    },
    timestamp::DbTimestamp,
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
    revoked_at: Option<DbTimestamp>,
    version: Uuid,
    created_at: DbTimestamp,
    updated_at: Option<DbTimestamp>,
}

impl BindingRow {
    fn select() -> sea_orm::Select<user_role::Entity> {
        user_role::Entity::find()
            .column_as(user::Column::Oid, "user_oid")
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

    fn into_record(self) -> UserRole {
        UserRole {
            oid: UserRoleOid::from_uuid(self.oid),
            user_oid: UserOid::from_uuid(self.user_oid),
            role_oid: RoleOid::from_uuid(self.role_oid),
            granted_by_user_oid: self.granted_by_user_oid.map(UserOid::from_uuid),
            reason: self.reason,
            enabled: self.enabled,
            revoked_at: self.revoked_at.map(utc),
            version: AuthorizationVersion::from_uuid(self.version),
            created_at: utc(self.created_at),
            updated_at: self.updated_at.map(utc),
        }
    }
}
