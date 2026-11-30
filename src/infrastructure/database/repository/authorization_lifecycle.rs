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
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend, DbErr, EntityTrait,
    QueryFilter, QuerySelect, QueryTrait, Statement, sea_query::Expr,
};
use uuid::Uuid;

use crate::database::{
    entity::{
        group_membership, group_role, role_permission, scope,
        user::{Column as UserColumn, Entity as UserEntity},
        user_group, user_role,
    },
    query::advisory_transaction_lock,
    repository::{
        authorization,
        authorization_graph::{live_group, live_group_role, live_membership, live_user_role},
    },
};

pub(crate) const OWNER_LIFECYCLE_LOCK_ID: i64 = 0x4F57_4E45_524C_0001;

/// Allow concurrent issuance while serializing it against authorization graph
/// writes. Acquire before resource, subject or client locks so graph writers
/// cannot hold an actor/client row while waiting for an issuance resource row.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "lock_authorization_issuance"))]
pub(crate) async fn lock_authorization_issuance(txn: &DatabaseTransaction) -> Result<(), DbErr> {
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT pg_advisory_xact_lock_shared($1)",
        [OWNER_LIFECYCLE_LOCK_ID.into()],
    ))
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
    let (kept_oid, kept_status) = match kept_login {
        Some((oid, status)) => (Some(oid), Some(status.to_owned())),
        None => (None, None),
    };
    txn.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        r#"
WITH subject AS (
    SELECT u.id, u.oid,
           ARRAY(
               SELECT s.oid::text FROM session s WHERE s.user_id = u.id
           ) AS session_oids
    FROM "user" u
    WHERE u.id = $1
)
UPDATE client_authorization artifact
SET revoked_at = COALESCE(artifact.revoked_at, now()),
    updated_at = now(),
    data = jsonb_set(artifact.data, '{_authority_withdrawn}', 'true'::jsonb, true)
FROM subject
WHERE subject.id = $1
  AND (
      artifact.data->>'user_oid' = subject.oid::text
      OR artifact.data#>>'{approval,user_oid}' = subject.oid::text
      OR artifact.data#>>'{interaction,selected_user_oid}' = subject.oid::text
      OR artifact.data->>'session_oid' = ANY(subject.session_oids)
      OR artifact.data#>>'{interaction,selected_session_oid}' = ANY(subject.session_oids)
      OR artifact.data->>'claimed_login_oid' IN (
          SELECT login.oid::text FROM login WHERE login.user_id = subject.id
      )
      OR artifact.data->>'device_authorization_oid' IN (
          SELECT relation.oid::text
          FROM client_authorization relation
          WHERE relation.type = 'device_authorization'
            AND relation.data->>'user_oid' = subject.oid::text
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM login keeping
      WHERE keeping.oid = $2
        AND keeping.user_id = subject.id
        AND keeping.status = $3
        AND keeping.client_authorization_id = artifact.id
        AND artifact.type IN ('authorization_request', 'device_authorization_request')
  )
"#,
        [user_id.into(), kept_oid.into(), kept_status.into()],
    ))
    .await?;
    Ok(version)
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

/// Candidate users with enough effective management permissions. This is only a
/// cheap prefilter; every candidate is revalidated through the trusted identity
/// loader before it counts as recoverable.
const RECOVERABLE_CANDIDATE_SQL: &str = r#"
WITH candidates AS (
    SELECT u.id, u.oid
    FROM "user" u
    WHERE u.enabled = true
      AND (NOT u.locked OR u.locked_until IS NOT NULL)
      AND EXISTS (
          SELECT 1 FROM user_credential uc
          WHERE uc.user_id = u.id
            AND uc.type IN ('password', 'passkey')
            AND (uc.expires_at IS NULL OR uc.expires_at > now())
      )
),
effective AS (
    SELECT urb.user_id AS user_id, scope.oid AS permission_oid,
           scope.enabled AS permission_enabled, scope.built_in AS permission_built_in,
           resource.uri AS resource_uri
    FROM user_role urb
    JOIN "role" rl ON rl.id = urb.role_id
    JOIN role_permission rpr ON rpr.role_id = rl.id
    JOIN scope ON scope.id = rpr.scope_id
    JOIN resource ON resource.oid = scope.resource_id AND resource.enabled = true
    WHERE urb.enabled = true AND urb.revoked_at IS NULL AND rl.enabled = true
    UNION
    SELECT gm.user_id, scope.oid, scope.enabled, scope.built_in, resource.uri
    FROM group_membership gm
    JOIN user_group ug ON ug.id = gm.group_id
    JOIN group_role grb ON grb.group_id = ug.id
    JOIN "role" rl ON rl.id = grb.role_id
    JOIN role_permission rpr ON rpr.role_id = rl.id
    JOIN scope ON scope.id = rpr.scope_id
    JOIN resource ON resource.oid = scope.resource_id AND resource.enabled = true
    WHERE gm.enabled = true AND gm.revoked_at IS NULL
      AND ug.enabled = true AND ug.deleted_at IS NULL
      AND grb.enabled = true AND grb.revoked_at IS NULL
      AND rl.enabled = true
)
SELECT c.id, c.oid
FROM candidates c
WHERE (
    SELECT count(DISTINCT e.permission_oid)
    FROM effective e
    WHERE e.user_id = c.id
      AND e.resource_uri = 'urn:identity:graphql'
      AND e.permission_enabled = true
      AND e.permission_built_in = true
) >= $1
"#;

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
    let full = target_permissions();
    let minimum = full.len() as i64;
    let rows = txn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            RECOVERABLE_CANDIDATE_SQL,
            [minimum.into()],
        ))
        .await?;
    for row in rows {
        let oid = row.try_get::<Uuid>("", "oid")?;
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

    let target_credential = txn
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            r#"
SELECT EXISTS (
    SELECT 1 FROM user_credential uc
    WHERE uc.user_id = $1
      AND uc.type IN ('password', 'passkey')
      AND (uc.expires_at IS NULL OR uc.expires_at > now())
) AS present
"#,
            [target_row.id.into()],
        ))
        .await?
        .and_then(|row| row.try_get::<bool>("", "present").ok())
        .unwrap_or(false);

    let target_is_active_owner = authorization::load_user_permission_authority(txn, target)
        .await?
        .is_some_and(|authority| authority.has_full_management_permissions());

    let rows = txn
        .query_all_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            RECOVERABLE_CANDIDATE_SQL,
            [(target_permissions().len() as i64).into()],
        ))
        .await?;
    let mut other_active_owner_count = 0u64;
    let mut other_usable_owner_count = 0u64;
    for row in rows {
        let oid = row.try_get::<Uuid>("", "oid")?;
        if oid == target.0 {
            continue;
        }
        let authority = authorization::load_user_permission_authority(txn, UserOid(oid)).await?;
        if authority
            .as_ref()
            .is_some_and(|authority| authority.has_full_management_permissions())
        {
            other_active_owner_count += 1;
            // The candidate SQL already requires an enabled, not-permanently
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
