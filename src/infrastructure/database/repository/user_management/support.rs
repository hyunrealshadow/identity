//! Locks, live-authority rechecks, cursor conditions and access invalidation shared by user writes.

use identity_domain::user::repository::UserProfilePatch;

use super::*;
use crate::database::repository::sql_support::contains_pattern;

pub(super) fn storage(error: DbErr) -> UserManagementRepositoryError {
    UserManagementRepositoryError::Storage(Box::new(error))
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

/// Values of one key in the stored authorization state.
pub(super) fn authorization_data(key: &str) -> Expr {
    json_text(
        (
            client_authorization::Entity,
            client_authorization::Column::Data,
        ),
        key,
    )
}

pub(super) async fn revoke_sessions(
    txn: &DatabaseTransaction,
    condition: impl sea_orm::sea_query::IntoCondition,
) -> Result<(), UserManagementRepositoryError> {
    session::Entity::update_many()
        .col_expr(session::Column::Status, Expr::value("revoked"))
        .col_expr(session::Column::RevokedAt, Expr::current_timestamp())
        .col_expr(session::Column::UpdatedAt, Expr::current_timestamp())
        .filter(condition)
        .exec(txn)
        .await
        .map_err(storage)?;
    Ok(())
}

/// Revoke the matching authorizations that are not already revoked.
pub(super) async fn revoke_authorizations(
    txn: &DatabaseTransaction,
    condition: Condition,
) -> Result<(), UserManagementRepositoryError> {
    use client_authorization::Column;
    client_authorization::Entity::update_many()
        .col_expr(Column::RevokedAt, Expr::current_timestamp())
        .col_expr(Column::UpdatedAt, Expr::current_timestamp())
        .filter(Column::RevokedAt.is_null())
        .filter(condition)
        .exec(txn)
        .await
        .map_err(storage)?;
    Ok(())
}

pub(super) async fn insert_password(
    txn: &DatabaseTransaction,
    user_id: i64,
    data: serde_json::Value,
) -> Result<(), UserManagementRepositoryError> {
    user_credential::ActiveModel {
        oid: Set(Uuid::new_v4()),
        user_id: Set(user_id),
        r#type: Set("password".to_owned()),
        data: Set(data),
        ..Default::default()
    }
    .insert(txn)
    .await
    .map_err(storage)?;
    Ok(())
}

/// Whether the change, already visible in this transaction, leaves a
/// recoverable authorization administrator.
pub(super) async fn keeps_recoverable_administrator(
    txn: &DatabaseTransaction,
) -> Result<bool, UserManagementRepositoryError> {
    match ensure_recoverable_authorization_administrator(txn).await {
        Ok(()) => Ok(true),
        Err(RecoverableAdminError::LastRecoverableAdministrator) => Ok(false),
        Err(RecoverableAdminError::Storage(error)) => Err(storage(error)),
    }
}

/// Set every profile attribute the patch carries.
pub(super) fn apply_profile(active: &mut user::ActiveModel, profile: &UserProfilePatch) {
    macro_rules! apply {
        ($($field:ident),+ $(,)?) => {$(
            if let Some(value) = &profile.$field {
                active.$field = Set(value.clone());
            }
        )+};
    }
    apply!(
        given_name,
        family_name,
        middle_name,
        nickname,
        profile,
        picture,
        website,
        gender,
        birthdate,
        zone_info,
        locale,
        address_formatted,
        address_street_address,
        address_locality,
        address_region,
        address_postal_code,
        address_country
    );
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
    revoke_sessions(
        txn,
        Condition::all()
            .add(session::Column::UserId.eq(user_id))
            .add(session::Column::Status.eq(SessionStatus::ACTIVE.as_str()))
            .add(session::Column::RevokedAt.is_null()),
    )
    .await?;
    login::Entity::update_many()
        .col_expr(login::Column::Status, Expr::value("failed"))
        .col_expr(login::Column::UpdatedAt, Expr::current_timestamp())
        .filter(login::Column::UserId.eq(user_id))
        .filter(login::Column::Status.is_in([
            "created",
            "identifier_verified",
            "mfa_required",
            "mfa_enrollment_required",
            "password_change_required",
        ]))
        .exec(txn)
        .await
        .map_err(storage)?;
    // Challenges of the account's logins and sessions; an email verification
    // or invitation followed without either stays.
    authentication_challenge::Entity::delete_many()
        .filter(authentication_challenge::Column::UserId.eq(user_id))
        .filter(
            Condition::any()
                .add(authentication_challenge::Column::LoginId.is_not_null())
                .add(authentication_challenge::Column::SessionId.is_not_null()),
        )
        .exec(txn)
        .await
        .map_err(storage)?;
    // Device requests and selected device authorizations carry the user OID.
    revoke_authorizations(
        txn,
        Condition::all()
            .add(client_authorization::Column::Type.eq("device_authorization"))
            .add(authorization_data("user_oid").eq(Uuid::from(user_oid).to_string())),
    )
    .await?;
    // Generation + binding versions + code/token/refresh revocation.
    sync_user_authority_in_txn(txn, user_id)
        .await
        .map_err(storage)?;
    Ok(())
}

pub(super) fn filtered_users(filter: &UserFilter) -> sea_orm::Select<UserEntity> {
    let mut select = UserEntity::find();
    if let Some(term) = &filter.query {
        let pattern = contains_pattern(term);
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
