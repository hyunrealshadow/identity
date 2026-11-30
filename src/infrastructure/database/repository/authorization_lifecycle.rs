//! Transaction-scoped Rust implementations of authorization lifecycle
//! invariants.
//!
//! These rules used to be enforced by PostgreSQL triggers. They now live here so
//! every business write can acquire the same locks, read authoritative state and
//! mutate within one transaction. Callers must already own the transaction.
//!
//! Lock order for authorization-sensitive work:
//! 1. `owner_lifecycle` advisory lock (global, cross-entry serialization; the
//!    historical name is retained for compatibility with existing callers)
//! 2. target resource rows
//! 3. account credential advisory lock, then subject row
//! 4. session advisory locks, then issuing client and parent artifact
//!
//! Recovery protection is capability-based: it counts enabled users whose
//! effective trusted permission set is complete and who hold a usable login
//! credential. Role keys, display names and built-in group membership are never
//! consulted.

use std::collections::BTreeSet;

use identity_domain::{
    authorization::{
        ManagementScope,
        authority::{UserPermissionAuthority, full_management_permissions},
        ids::AuthorizationVersion,
        recovery::OwnerAccessSnapshot,
    },
    openid_connect::API_RESOURCE,
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QuerySelect, QueryTrait, Select,
    sea_query::{Expr, ExprTrait, IntoIden},
};
use uuid::Uuid;

use crate::database::{
    client_authorization_boundary::withdraw_artifacts,
    entity::{
        client_authorization, group_membership, group_role, login, role_permission, scope, session,
        user::{Column as UserColumn, Entity as UserEntity},
        user_credential, user_group, user_role,
    },
    query::{
        advisory_transaction_lock, advisory_transaction_lock_shared, json_path_text, json_text,
    },
    repository::{
        authorization,
        authorization_graph::{
            held_resource_scopes, live_group, live_group_role, live_membership, live_user_role,
        },
        shared::unexpired_credential,
    },
};

pub(crate) const OWNER_LIFECYCLE_LOCK_ID: i64 = 0x4F57_4E45_524C_0001;

/// Allow concurrent issuance while serializing it against authorization graph
/// writes. Acquire before resource, subject or client locks so graph writers
/// cannot hold an actor/client row while waiting for an issuance resource row.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "lock_authorization_issuance"))]
pub(crate) async fn lock_authorization_issuance(txn: &DatabaseTransaction) -> Result<(), DbErr> {
    txn.execute(&advisory_transaction_lock_shared(Expr::value(
        OWNER_LIFECYCLE_LOCK_ID,
    )))
    .await?;
    Ok(())
}

/// Acquire the global authorization-lifecycle serialization lock. Callers must
/// do this before reading authority facts. There is no mutable policy-state row
/// to stamp: snapshots bind to the derived catalog fingerprint instead.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "lock_owner_lifecycle"))]
pub(crate) async fn lock_owner_lifecycle(txn: &DatabaseTransaction) -> Result<(), DbErr> {
    txn.execute(&advisory_transaction_lock(Expr::value(
        OWNER_LIFECYCLE_LOCK_ID,
    )))
    .await?;
    Ok(())
}

/// Rotate the core user UUID optimistic-lock token; a successful write stores one
/// fresh UUID and never reuses an earlier value.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "renew_user_version"))]
pub(crate) async fn renew_user_version_in_txn(
    txn: &DatabaseTransaction,
    user_id: i64,
) -> Result<AuthorizationVersion, DbErr> {
    let version = Uuid::new_v4();
    let updated = UserEntity::update_many()
        .col_expr(UserColumn::Version, Expr::value(version))
        .col_expr(UserColumn::UpdatedAt, Expr::current_timestamp())
        .filter(UserColumn::Id.eq(user_id))
        .exec(txn)
        .await?;
    if updated.rows_affected != 1 {
        return Err(DbErr::RecordNotFound(
            "user version target is missing".to_owned(),
        ));
    }
    Ok(AuthorizationVersion::from_uuid(version))
}

/// Permanently withdraw every existing authorization artifact owned by a user.
///
/// This is distinct from [`renew_user_version_in_txn`], which is optimistic-lock
/// bookkeeping only. A real authority-changing event must rotate the user CAS
/// token *and* tombstone all already-issued artifacts: queued/approved device
/// requests, authorization requests, codes, access tokens and refresh tokens,
/// including rows that were already consumed or revoked as single-use parents.
/// The `_authority_withdrawn` JSON marker is never cleared, so disable/enable,
/// lock/unlock and remove/re-add cycles cannot revive old credentials.
///
/// Matching is limited to the subject: explicit `user_oid`, device
/// `approval.user_oid`, interactions/artifacts bound to one of the user's
/// sessions, queued device requests claimed by one of the user's logins, and
/// tokens linked to that user's device authorization relations. Client-only
/// artifacts without a subject link are preserved.
///
/// The CAS rotation deliberately runs first. Every issuance path locks the user
/// row `FOR SHARE` before reading the authority fingerprint and inserting
/// artifacts, so a concurrent issuance either commits before the CAS write (and
/// is then visible to the following artifact UPDATE) or blocks until this
/// transaction commits. That closes the consume-then-withdraw window where a
/// newly minted child could otherwise escape tombstoning.
pub(crate) async fn withdraw_user_authority_in_txn(
    txn: &DatabaseTransaction,
    user_id: i64,
) -> Result<AuthorizationVersion, DbErr> {
    withdraw_user_authority_for_enrollment_in_txn(txn, user_id, None).await
}

/// [`withdraw_user_authority_in_txn`] for a credential enrolled while a
/// sign-in interaction is waiting on it.
///
/// The pending authorization or device request bound to `enrolling_login`
/// has not issued anything yet: the user completes its authentication with
/// the credential being added, so withdrawing it would end the very sign-in
/// that requires the enrollment. The request is spared only while that login
/// belongs to the user and is still in the enrollment phase. Every other
/// artifact, including other pending interactions, is withdrawn as usual.
pub(crate) async fn withdraw_user_authority_for_enrollment_in_txn(
    txn: &DatabaseTransaction,
    user_id: i64,
    enrolling_login: Option<Uuid>,
) -> Result<AuthorizationVersion, DbErr> {
    withdraw_user_authority_for_login_in_txn(
        txn,
        user_id,
        enrolling_login.map(|oid| (oid, "mfa_enrollment_required")),
    )
    .await
}

/// [`withdraw_user_authority_in_txn`] sparing the pending authorization or
/// device request of one active `kept_login` when its flow continues after
/// the credential change (enrollment, required password change, or reset).
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "withdraw_user_authority"))]
pub(crate) async fn withdraw_user_authority_for_login_in_txn(
    txn: &DatabaseTransaction,
    user_id: i64,
    kept_login: Option<(Uuid, &str)>,
) -> Result<AuthorizationVersion, DbErr> {
    let version = renew_user_version_in_txn(txn, user_id).await?;
    let user_oid = UserEntity::find_by_id(user_id)
        .select_only()
        .column(UserColumn::Oid)
        .into_tuple::<Uuid>()
        .one(txn)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound("user is missing".to_owned()))?
        .to_string();
    let data = (
        client_authorization::Entity,
        client_authorization::Column::Data,
    );
    let sessions = session::Entity::find()
        .select_only()
        .expr(oid_text(session::Entity, session::Column::Oid))
        .filter(session::Column::UserId.eq(user_id))
        .into_query();
    let logins = login::Entity::find()
        .select_only()
        .expr(oid_text(login::Entity, login::Column::Oid))
        .filter(login::Column::UserId.eq(user_id))
        .into_query();
    let relations = client_authorization::Entity::find()
        .select_only()
        .expr(oid_text(
            client_authorization::Entity,
            client_authorization::Column::Oid,
        ))
        .filter(client_authorization::Column::Type.eq("device_authorization"))
        .filter(json_text(data, "user_oid").eq(user_oid.clone()))
        .into_query();
    let mut artifacts = Condition::all().add(
        Condition::any()
            .add(json_text(data, "user_oid").eq(user_oid.clone()))
            .add(json_path_text(data, &["approval"], "user_oid").eq(user_oid.clone()))
            .add(json_path_text(data, &["interaction"], "selected_user_oid").eq(user_oid))
            .add(json_text(data, "session_oid").in_subquery(sessions.clone()))
            .add(
                json_path_text(data, &["interaction"], "selected_session_oid")
                    .in_subquery(sessions),
            )
            .add(json_text(data, "claimed_login_oid").in_subquery(logins))
            .add(json_text(data, "device_authorization_oid").in_subquery(relations)),
    );
    if let Some((kept_oid, kept_status)) = kept_login {
        artifacts = artifacts.add(Expr::not_exists(
            login::Entity::find()
                .select_only()
                .column(login::Column::Id)
                .filter(login::Column::Oid.eq(kept_oid))
                .filter(login::Column::UserId.eq(user_id))
                .filter(login::Column::Status.eq(kept_status))
                .filter(
                    Expr::col((login::Entity, login::Column::ClientAuthorizationId)).equals((
                        client_authorization::Entity,
                        client_authorization::Column::Id,
                    )),
                )
                .filter(
                    client_authorization::Column::Type
                        .is_in(["authorization_request", "device_authorization_request"]),
                )
                .into_query(),
        ));
    }
    withdraw_artifacts(txn, artifacts).await?;
    Ok(version)
}

fn oid_text(entity: impl IntoIden, column: impl IntoIden) -> Expr {
    Expr::col((entity, column)).cast_as("text")
}

/// Authorization graph change whose effective holders lose existing credentials.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuthorityChange {
    /// A role's state or permission set.
    Role(i64),
    /// A scope's state.
    Scope(i64),
    /// A resource's state.
    Resource(Uuid),
    /// A group's state or role set.
    Group(i64),
}

impl AuthorityChange {
    /// Roles the change reaches, matched against a binding's role column.
    /// `None` when it reaches a group's members directly.
    fn reaches(self, role_column: impl ColumnTrait) -> Option<Expr> {
        let granting = |scopes: Condition| {
            role_column.in_subquery(
                role_permission::Entity::find()
                    .select_only()
                    .column(role_permission::Column::RoleId)
                    .filter(scopes)
                    .into_query(),
            )
        };
        match self {
            Self::Role(role_id) => Some(role_column.eq(role_id)),
            Self::Scope(scope_id) => Some(granting(
                Condition::all().add(role_permission::Column::ScopeId.eq(scope_id)),
            )),
            Self::Resource(resource_oid) => Some(granting(
                Condition::all().add(
                    role_permission::Column::ScopeId.in_subquery(
                        scope::Entity::find()
                            .select_only()
                            .column(scope::Column::Id)
                            .filter(scope::Column::ResourceId.eq(resource_oid))
                            .into_query(),
                    ),
                ),
            )),
            Self::Group(_) => None,
        }
    }

    /// Groups whose members hold the changed authority.
    fn groups(self) -> Condition {
        let mut groups = group_role::Entity::find()
            .select_only()
            .column(group_role::Column::GroupId)
            .filter(live_group_role());
        match self {
            Self::Group(group_id) => {
                return Condition::all().add(group_membership::Column::GroupId.eq(group_id));
            }
            // A role change also covers members of currently disabled groups.
            Self::Role(_) => {}
            Self::Scope(_) | Self::Resource(_) => {
                groups = groups.inner_join(user_group::Entity).filter(live_group());
            }
        }
        if let Some(roles) = self.reaches(group_role::Column::RoleId) {
            groups = groups.filter(roles);
        }
        Condition::all().add(group_membership::Column::GroupId.in_subquery(groups.into_query()))
    }

    /// Users holding the changed authority directly or through a group, in the
    /// deterministic order their rows are locked.
    async fn affected_user_ids(self, txn: &DatabaseTransaction) -> Result<BTreeSet<i64>, DbErr> {
        let mut users: BTreeSet<i64> = group_membership::Entity::find()
            .select_only()
            .column(group_membership::Column::UserId)
            .filter(live_membership())
            .filter(self.groups())
            .into_tuple::<i64>()
            .all(txn)
            .await?
            .into_iter()
            .collect();
        if let Some(roles) = self.reaches(user_role::Column::RoleId) {
            users.extend(
                user_role::Entity::find()
                    .select_only()
                    .column(user_role::Column::UserId)
                    .filter(live_user_role())
                    .filter(roles)
                    .into_tuple::<i64>()
                    .all(txn)
                    .await?,
            );
        }
        Ok(users)
    }
}

/// Permanently withdraw every user whose effective authority includes the
/// changed definition, directly or through a group. The caller holds
/// [`lock_owner_lifecycle`].
///
/// Rotating each user's CAS token and the durable withdrawal marker prevent a
/// disable/enable or remove/re-add cycle from reviving an older credential.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "withdraw_affected_users"))]
pub(crate) async fn withdraw_affected_users_in_txn(
    txn: &DatabaseTransaction,
    change: AuthorityChange,
) -> Result<(), DbErr> {
    for user_id in change.affected_user_ids(txn).await? {
        withdraw_user_authority_in_txn(txn, user_id).await?;
    }
    Ok(())
}

/// When an account's enabled/locked state or credential set changes, rotate the
/// CAS token and permanently withdraw every existing subject credential. This
/// runs on both withdrawal and restoration transitions; the marker makes the
/// withdrawal one-way even though the account becomes available again.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "sync_user_authority"))]
pub(crate) async fn sync_user_authority_in_txn(
    txn: &DatabaseTransaction,
    user_id: i64,
) -> Result<AuthorizationVersion, DbErr> {
    withdraw_user_authority_in_txn(txn, user_id).await
}

/// Unexpired credentials that can start a sign-in of the given user.
pub(crate) fn sign_in_credentials(user_id: impl Into<Expr>) -> Select<user_credential::Entity> {
    user_credential::Entity::find()
        .filter(
            Expr::col((user_credential::Entity, user_credential::Column::UserId))
                .eq(user_id.into()),
        )
        .filter(user_credential::Column::Type.is_in(["password", "passkey"]))
        .filter(unexpired_credential())
}

/// Candidate users with enough effective management permissions. This is only a
/// cheap prefilter; every candidate is revalidated through the trusted identity
/// loader before it counts as recoverable.
async fn recoverable_candidates(txn: &DatabaseTransaction) -> Result<Vec<Uuid>, DbErr> {
    let minimum = target_permissions().len() as i64;
    let user_id = || Expr::col((UserEntity, UserColumn::Id));
    let held = held_resource_scopes(user_id(), API_RESOURCE)
        .filter(scope::Column::Enabled.eq(true))
        .filter(scope::Column::BuiltIn.eq(true))
        .select_only()
        .expr(Expr::col((scope::Entity, scope::Column::Id)).count())
        .into_query();
    UserEntity::find()
        .select_only()
        .column(UserColumn::Oid)
        .filter(UserColumn::Enabled.eq(true))
        .filter(
            Condition::any()
                .add(UserColumn::Locked.eq(false))
                .add(UserColumn::LockedUntil.is_not_null()),
        )
        .filter(Expr::exists(sign_in_credentials(user_id()).into_query()))
        .filter(Expr::expr(held).gte(minimum))
        .into_tuple::<Uuid>()
        .all(txn)
        .await
}

/// The exact capability a recoverable authorization administrator must hold.
#[must_use]
pub(crate) fn target_permissions() -> BTreeSet<ManagementScope> {
    full_management_permissions()
}

fn is_recoverable_full_authority(authority: &UserPermissionAuthority) -> bool {
    authority.has_full_management_permissions()
}

/// Ensure at least one recoverable authorization administrator remains.
///
/// Call this AFTER the proposed authorization/account/credential mutation and
#[derive(Debug)]
pub(crate) enum RecoverableAdminError {
    LastRecoverableAdministrator,
    Storage(DbErr),
}

impl From<DbErr> for RecoverableAdminError {
    fn from(error: DbErr) -> Self {
        Self::Storage(error)
    }
}

/// BEFORE audit/commit, while holding [`lock_owner_lifecycle`]. It sees the
/// transaction's own updates. It returns an error when no enabled user with a
/// usable credential holds the exact complete trusted management permission
/// set. Temporary finite automatic locks still count as recoverable; permanent
/// lock/disablement or credential loss does not.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "ensure_recoverable_authorization_administrator"))]
pub(crate) async fn ensure_recoverable_authorization_administrator(
    txn: &DatabaseTransaction,
) -> Result<(), RecoverableAdminError> {
    for oid in recoverable_candidates(txn).await? {
        let authority = authorization::load_user_permission_authority(txn, UserOid(oid)).await?;
        if authority
            .as_ref()
            .is_some_and(is_recoverable_full_authority)
        {
            return Ok(());
        }
    }
    Err(RecoverableAdminError::LastRecoverableAdministrator)
}

/// Recovery facts for the `OwnerRecoverabilityPort` compatibility adapter.
///
/// `target_is_active_owner` now means "target holds the full trusted management
/// capability set", never membership in a fixed role.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "recoverable_authorization_snapshot"))]
pub(crate) async fn recoverable_authorization_snapshot_in_txn(
    txn: &DatabaseTransaction,
    target: UserOid,
) -> Result<OwnerAccessSnapshot, DbErr> {
    let target_row = UserEntity::find()
        .filter(UserColumn::Oid.eq(target.0))
        .one(txn)
        .await?
        .ok_or_else(|| DbErr::Custom("recoverable authorization target is missing".to_owned()))?;

    let target_credential = sign_in_credentials(target_row.id).count(txn).await? > 0;

    let target_is_active_owner = authorization::load_user_permission_authority(txn, target)
        .await?
        .is_some_and(|authority| authority.has_full_management_permissions());

    let mut other_active_owner_count = 0u64;
    let mut other_usable_owner_count = 0u64;
    for oid in recoverable_candidates(txn).await? {
        if oid == target.0 {
            continue;
        }
        let authority = authorization::load_user_permission_authority(txn, UserOid(oid)).await?;
        if authority
            .as_ref()
            .is_some_and(|authority| authority.has_full_management_permissions())
        {
            other_active_owner_count += 1;
            // The candidate query already requires an enabled, not-permanently
            // locked user with a usable credential.
            other_usable_owner_count += 1;
        }
    }

    Ok(OwnerAccessSnapshot {
        target_user_enabled: target_row.enabled,
        target_has_recoverable_credential: target_credential
            && (!target_row.locked || target_row.locked_until.is_some()),
        target_is_active_owner,
        other_active_owner_count,
        other_usable_owner_count,
    })
}
