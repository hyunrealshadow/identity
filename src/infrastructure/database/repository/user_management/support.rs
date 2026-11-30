//! Locks, live-authority rechecks, cursor conditions and access invalidation shared by user writes.

use super::*;

pub(super) fn storage(error: DbErr) -> UserManagementRepositoryError {
    UserManagementRepositoryError::Storage(Box::new(error))
}

pub(super) fn corrupt() -> UserManagementRepositoryError {
    UserManagementRepositoryError::CorruptRecord
}

pub(super) async fn stored_user_version<C: ConnectionTrait>(
    db: &C,
    user_id: i64,
) -> Result<Uuid, UserManagementRepositoryError> {
    let row = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT version FROM \"user\" WHERE id = $1",
            [user_id.into()],
        ))
        .await
        .map_err(storage)?
        .ok_or_else(corrupt)?;
    row.try_get::<Uuid>("", "version").map_err(storage)
}

pub(super) fn map_domain_user(error: UserRepositoryError) -> UserManagementRepositoryError {
    match error {
        UserRepositoryError::QueryFailed(source) => UserManagementRepositoryError::Storage(source),
        _ => UserManagementRepositoryError::CorruptRecord,
    }
}

pub(super) async fn identifier_exists<C: ConnectionTrait>(
    db: &C,
    column: user::Column,
    normalized: &str,
    except_id: Option<i64>,
) -> Result<bool, UserManagementRepositoryError> {
    let mut query = UserEntity::find().filter(column.eq(normalized));
    if let Some(exclude) = except_id {
        query = query.filter(UserColumn::Id.ne(exclude));
    }
    query
        .one(db)
        .await
        .map(|model| model.is_some())
        .map_err(storage)
}

pub(super) use crate::database::repository::sql_support::escape_like;

pub(super) fn cursor_condition(
    cursor: &SortKey,
    comparison: CursorComparison,
    order: ManagementUserOrder,
) -> Condition {
    use identity_application::user::management::UserOrder;
    match (cursor, order) {
        (
            SortKey::Timestamp {
                at,
                tie: Tie::Id(id),
            },
            UserOrder::CreatedAtAsc,
        ) => column_cursor_condition(
            UserColumn::CreatedAt,
            at.fixed_offset(),
            *id,
            comparison,
            true,
        ),
        (
            SortKey::Timestamp {
                at,
                tie: Tie::Id(id),
            },
            UserOrder::CreatedAtDesc,
        ) => column_cursor_condition(
            UserColumn::CreatedAt,
            at.fixed_offset(),
            *id,
            comparison,
            false,
        ),
        (
            SortKey::Text {
                value,
                tie: Tie::Id(id),
            },
            UserOrder::UsernameAsc,
        ) => column_cursor_condition(
            UserColumn::NameNormalized,
            value.clone(),
            *id,
            comparison,
            true,
        ),
        (
            SortKey::Text {
                value,
                tie: Tie::Id(id),
            },
            UserOrder::UsernameDesc,
        ) => column_cursor_condition(
            UserColumn::NameNormalized,
            value.clone(),
            *id,
            comparison,
            false,
        ),
        _ => Condition::all().add(UserColumn::Id.eq(-1_i64)),
    }
}

fn column_cursor_condition<V: Clone + Into<sea_orm::Value>>(
    column: user::Column,
    value: V,
    id: i64,
    comparison: CursorComparison,
    ascending: bool,
) -> Condition {
    let forward = matches!(comparison, CursorComparison::After) == ascending;
    if forward {
        Condition::any().add(column.gt(value.clone())).add(
            Condition::all()
                .add(column.eq(value))
                .add(UserColumn::Id.gt(id)),
        )
    } else {
        Condition::any().add(column.lt(value.clone())).add(
            Condition::all()
                .add(column.eq(value))
                .add(UserColumn::Id.lt(id)),
        )
    }
}

pub(super) async fn invalidate_access_in_txn(
    txn: &DatabaseTransaction,
    user_oid: UserOid,
    user_id: i64,
) -> Result<(), UserManagementRepositoryError> {
    // Lock order: owner lifecycle (held by caller), credential, sessions.
    lock_user_credentials(txn, user_oid)
        .await
        .map_err(storage)?;
    lock_account_sessions(txn, user_id).await.map_err(storage)?;
    // Sessions and pending login flows.
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE session SET status = 'revoked', revoked_at = now(), updated_at = now() \
         WHERE user_id = $1 AND status = 'active' AND revoked_at IS NULL",
        [user_id.into()],
    ))
    .await
    .map_err(storage)?;
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE login SET status = 'failed', updated_at = now() \
         WHERE user_id = $1 AND status IN ('created', 'identifier_verified', 'mfa_required', 'mfa_enrollment_required', 'password_change_required')",
        [user_id.into()],
    ))
    .await
    .map_err(storage)?;
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        // Challenges of the account's logins and sessions; an email
        // verification or invitation followed without either stays.
        "DELETE FROM authentication_challenge WHERE user_id = $1 \
         AND (login_id IS NOT NULL OR session_id IS NOT NULL)",
        [user_id.into()],
    ))
    .await
    .map_err(storage)?;
    // Device requests and selected device authorizations carry the user OID.
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "UPDATE client_authorization SET revoked_at = now(), updated_at = now() \
         WHERE type = 'device_authorization' AND revoked_at IS NULL AND data->>'user_oid' = $1",
        [Uuid::from(user_oid).to_string().into()],
    ))
    .await
    .map_err(storage)?;
    // Generation + binding versions + code/token/refresh revocation.
    sync_user_authority_in_txn(txn, user_id)
        .await
        .map_err(storage)?;
    Ok(())
}

pub(super) fn filtered_users(filter: &UserFilter) -> sea_orm::Select<UserEntity> {
    let mut select = UserEntity::find();
    if let Some(term) = &filter.query {
        let pattern = format!("%{}%", escape_like(term));
        select = select.filter(
            Condition::any()
                .add(UserColumn::NameNormalized.like(pattern.clone()))
                .add(UserColumn::EmailNormalized.like(pattern)),
        );
    }
    if let Some(username) = &filter.username {
        select = select.filter(UserColumn::NameNormalized.eq(username));
    }
    if let Some(email) = &filter.email {
        select = select.filter(UserColumn::EmailNormalized.eq(email));
    }
    if let Some(enabled) = filter.enabled {
        select = select.filter(UserColumn::Enabled.eq(enabled));
    }
    if let Some(locked) = filter.locked {
        let now = Utc::now().fixed_offset();
        if locked {
            select = select.filter(
                Condition::all().add(UserColumn::Locked.eq(true)).add(
                    Condition::any()
                        .add(UserColumn::LockedUntil.is_null())
                        .add(UserColumn::LockedUntil.gt(now)),
                ),
            );
        } else {
            select = select.filter(
                Condition::any().add(UserColumn::Locked.eq(false)).add(
                    Condition::all()
                        .add(UserColumn::LockedUntil.is_not_null())
                        .add(UserColumn::LockedUntil.lte(now)),
                ),
            );
        }
    }
    if let Some(from) = filter.created_from {
        select = select.filter(UserColumn::CreatedAt.gte(from.fixed_offset()));
    }
    if let Some(before) = filter.created_before {
        select = select.filter(UserColumn::CreatedAt.lt(before.fixed_offset()));
    }
    select
}

pub(super) fn storage_any(
    error: impl std::error::Error + Send + Sync + 'static,
) -> UserManagementRepositoryError {
    UserManagementRepositoryError::Storage(Box::new(error))
}
