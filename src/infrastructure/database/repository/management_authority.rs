//! Transaction-scoped management authority recheck and audit, shared by every
//! management write.

use std::time::Duration;

use identity_application::{
    authorization::{
        CurrentManagementAuthority, DEFAULT_RECENT_AAL2_TTL, ManagementAuthority,
        ManagementAuthorizationError, ManagementAuthorizationRequest, ManagementTarget,
        evaluate_management_authority,
    },
    client::ClientManagementRepositoryError,
    key::management::KeyManagementRepositoryError,
    rbac::{GroupManagementRepositoryError, RbacManagementRepositoryError},
    setting::{SessionSettings, management::InstanceSettingRepositoryError},
};
use identity_domain::{
    audit::AuditRecord,
    authorization::{ActorPrincipal, ManagementScope, authority::UserPermissionAuthority},
    openid_connect::API_RESOURCE,
    user::{UserOid, repository::UserRepositoryError},
};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait, JoinType,
    PaginatorTrait, QueryFilter, QuerySelect, RelationTrait,
};

use super::{
    authorization::load_user_permission_authority,
    authorization_graph::lock_user_id,
    authorization_lifecycle::{
        RecoverableAdminError, ensure_recoverable_authorization_administrator, lock_owner_lifecycle,
    },
    client_authority::load_client_scope_authority,
    setting::read_section,
};
use crate::database::{
    audit,
    entity::{client, client_scope, resource, scope},
};

/// Failure of a shared management authority or audit step. Every management
/// repository error converts from it.
pub(crate) enum ManagementAuthorityError {
    Storage(DbErr),
    Authorization(ManagementAuthorizationError),
    AuditFailed(DbErr),
}

macro_rules! impl_from_management_authority_error {
    ($($error:ident),+ $(,)?) => {$(
        impl From<ManagementAuthorityError> for $error {
            fn from(error: ManagementAuthorityError) -> Self {
                match error {
                    ManagementAuthorityError::Storage(source) => Self::Storage(Box::new(source)),
                    ManagementAuthorityError::Authorization(source) => Self::Authorization(source),
                    ManagementAuthorityError::AuditFailed(source) => {
                        Self::AuditFailed(Box::new(source))
                    }
                }
            }
        }
    )+};
}

impl_from_management_authority_error!(
    ClientManagementRepositoryError,
    GroupManagementRepositoryError,
    InstanceSettingRepositoryError,
    KeyManagementRepositoryError,
    RbacManagementRepositoryError,
);

impl From<ManagementAuthorityError> for UserRepositoryError {
    fn from(error: ManagementAuthorityError) -> Self {
        match error {
            ManagementAuthorityError::Storage(source) => Self::QueryFailed(Box::new(source)),
            ManagementAuthorityError::Authorization(source) => Self::Authorization(source),
            ManagementAuthorityError::AuditFailed(source) => Self::AuditFailed(Box::new(source)),
        }
    }
}

/// Failure of [`append_guarded_audit`].
pub(crate) enum GuardedAuditError {
    Recovery(RecoverableAdminError),
    Audit(ManagementAuthorityError),
}

/// Only the explicit protection result is a business conflict. Any other
/// database failure stays a storage failure instead of claiming that the last
/// administrator check failed.
macro_rules! impl_from_recoverable_admin_error {
    ($($error:ident => $protected:ident),+ $(,)?) => {$(
        impl From<RecoverableAdminError> for $error {
            fn from(error: RecoverableAdminError) -> Self {
                match error {
                    RecoverableAdminError::LastRecoverableAdministrator => Self::$protected,
                    RecoverableAdminError::Storage(source) => Self::Storage(Box::new(source)),
                }
            }
        }

        impl From<GuardedAuditError> for $error {
            fn from(error: GuardedAuditError) -> Self {
                match error {
                    GuardedAuditError::Recovery(source) => source.into(),
                    GuardedAuditError::Audit(source) => source.into(),
                }
            }
        }
    )+};
}

impl_from_recoverable_admin_error!(
    ClientManagementRepositoryError => LastRecoverableAdministrator,
    GroupManagementRepositoryError => LastRecoveryProtected,
    InstanceSettingRepositoryError => LastRecoverableAdministrator,
    KeyManagementRepositoryError => LastRecoverableAdministrator,
    RbacManagementRepositoryError => LastRecoverableAdministrator,
);

/// Lock the issuing client row. A deleted or disabled client fails closed.
async fn recheck_issuing_client(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
) -> Result<(), ManagementAuthorityError> {
    client::Entity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(authority.client_oid))
        .filter(client::Column::Enabled.eq(true))
        .lock_exclusive()
        .into_tuple::<i64>()
        .one(txn)
        .await
        .map_err(ManagementAuthorityError::Storage)?
        .ok_or(ManagementAuthorityError::Authorization(
            ManagementAuthorizationError::NoCurrentGrant,
        ))?;
    Ok(())
}

/// Whether `required` is currently within the issuing client's ceiling.
/// The caller holds the client row.
pub(crate) async fn client_holds_management_scope(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    required: ManagementScope,
) -> Result<bool, DbErr> {
    let assigned = client_scope::Entity::find()
        .inner_join(client::Entity)
        .inner_join(scope::Entity)
        .join(JoinType::InnerJoin, scope::Relation::Resource.def())
        .filter(client::Column::Oid.eq(authority.client_oid))
        .filter(scope::Column::Code.eq(required.name()))
        .filter(scope::Column::Enabled.eq(true))
        .filter(resource::Column::Uri.eq(API_RESOURCE))
        .filter(resource::Column::Enabled.eq(true))
        .count(txn)
        .await?;
    Ok(assigned > 0)
}

/// Require the operation's scope to still be within the issuing client's
/// current ceiling. The caller holds the client row.
async fn recheck_client_ceiling(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    required: ManagementScope,
) -> Result<(), ManagementAuthorityError> {
    if !client_holds_management_scope(txn, authority, required)
        .await
        .map_err(ManagementAuthorityError::Storage)?
    {
        return Err(ManagementAuthorityError::Authorization(
            ManagementAuthorizationError::PermissionNotAuthorized {
                permission: required,
            },
        ));
    }
    Ok(())
}

/// Lock the authoritative actor user row `FOR UPDATE` before reading its live
/// management permissions in the same transaction.
async fn lock_and_load_user_authority(
    txn: &DatabaseTransaction,
    user_oid: UserOid,
) -> Result<Option<UserPermissionAuthority>, DbErr> {
    if lock_user_id(txn, user_oid).await?.is_none() {
        return Ok(None);
    }
    load_user_permission_authority(txn, user_oid).await
}

pub(crate) async fn recent_authentication_ttl<C: ConnectionTrait>(db: &C) -> Duration {
    read_section::<SessionSettings, _>(db)
        .await
        .map(|settings| settings.recent_authentication_lifetime())
        .unwrap_or(DEFAULT_RECENT_AAL2_TTL)
}

async fn load_current_authority(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
) -> Result<Option<CurrentManagementAuthority>, DbErr> {
    match &authority.actor.principal {
        ActorPrincipal::User { user_oid, .. } => lock_and_load_user_authority(txn, *user_oid)
            .await
            .map(|current| current.map(CurrentManagementAuthority::UserPermissions)),
        ActorPrincipal::Client { client_oid } => load_client_scope_authority(txn, *client_oid)
            .await
            .map(|current| current.map(CurrentManagementAuthority::ClientScopes)),
    }
}

/// The target holds the complete trusted management capability set.
///
/// This replaces the retired "is Owner" check; it never inspects role keys,
/// display names or built-in group membership.
async fn target_is_owner(txn: &DatabaseTransaction, user_oid: UserOid) -> Result<bool, DbErr> {
    let authority = load_user_permission_authority(txn, user_oid).await?;
    Ok(authority.is_some_and(|authority| authority.has_full_management_permissions()))
}

/// Open a management write: take the global lifecycle lock, then lock and
/// re-verify the issuing client.
///
/// A client disabled or reconfigured while the write waited for the lifecycle
/// lock is rejected before any credential or user lock. Lock order: lifecycle
/// -> client -> credentials -> users. Complete the check with
/// [`recheck_actor_authority`] after taking further locks, or use
/// [`recheck_authority`] when there are none.
pub(crate) async fn lock_management_write(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
) -> Result<(), ManagementAuthorityError> {
    lock_owner_lifecycle(txn)
        .await
        .map_err(ManagementAuthorityError::Storage)?;
    recheck_issuing_client(txn, authority).await
}

/// Re-verify entry authority with authoritative rows in the write transaction.
pub(crate) async fn recheck_authority(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    required: ManagementScope,
    target_user: Option<UserOid>,
) -> Result<CurrentManagementAuthority, ManagementAuthorityError> {
    lock_management_write(txn, authority).await?;
    recheck_actor_authority(txn, authority, required, target_user).await
}

/// Re-verify the actor's live authority over the target. The caller holds the
/// locks of [`lock_management_write`].
pub(crate) async fn recheck_actor_authority(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    required: ManagementScope,
    target_user: Option<UserOid>,
) -> Result<CurrentManagementAuthority, ManagementAuthorityError> {
    recheck_client_ceiling(txn, authority, required).await?;
    let current = load_current_authority(txn, authority)
        .await
        .map_err(ManagementAuthorityError::Storage)?;
    let target = match target_user {
        Some(user_oid) => ManagementTarget::user(
            user_oid,
            target_is_owner(txn, user_oid)
                .await
                .map_err(ManagementAuthorityError::Storage)?,
        ),
        None => ManagementTarget::instance(),
    };
    let recent_aal2_ttl = recent_authentication_ttl(txn).await;
    evaluate_management_authority(&ManagementAuthorizationRequest {
        actor: &authority.actor,
        token_scopes: &authority.token_scopes,
        required,
        target,
        current_authority: current.as_ref(),
        now: Timestamp::now(),
        recent_aal2_ttl,
    })
    .map_err(ManagementAuthorityError::Authorization)?;
    current.ok_or(ManagementAuthorityError::Authorization(
        ManagementAuthorizationError::NoCurrentGrant,
    ))
}

/// Record a management change as performed by `authority`.
pub(crate) async fn append_semantic_audit(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    record: AuditRecord,
) -> Result<(), ManagementAuthorityError> {
    audit::record(txn, record.by(&authority.actor))
        .await
        .map_err(ManagementAuthorityError::AuditFailed)
}

/// Reject the change if it removed the last recoverable authorization
/// administrator, then record it as performed by `authority`.
pub(crate) async fn append_guarded_audit(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    record: AuditRecord,
) -> Result<(), GuardedAuditError> {
    ensure_recoverable_authorization_administrator(txn)
        .await
        .map_err(GuardedAuditError::Recovery)?;
    append_semantic_audit(txn, authority, record)
        .await
        .map_err(GuardedAuditError::Audit)
}
