//! Assigning and revoking user roles under the delegation and recovery guards.

use std::collections::{BTreeMap, BTreeSet};

use identity_application::authorization::ManagementAuthority;

use super::*;
use crate::database::repository::authorization_graph::lock_roles;

/// User and role rows locked for one change of a user's direct roles.
struct LockedGrants {
    user_id: i64,
    user_version: Uuid,
    roles: Vec<LockedRole>,
    /// Live direct bindings of `roles`, by role row id.
    bindings: BTreeMap<i64, user_role::Model>,
}

/// Re-check role-assignment authority for the target, then lock the user, the
/// requested roles and their live bindings.
async fn lock_grants(
    txn: &DatabaseTransaction,
    authority: &ManagementAuthority,
    user_oid: UserOid,
    expected_user_version: Uuid,
    role_oids: &[RoleOid],
) -> Result<LockedGrants, RbacManagementRepositoryError> {
    recheck_authority(
        txn,
        authority,
        ManagementScope::RoleAssignmentsWrite,
        Some(user_oid),
    )
    .await?;
    let user = user::Entity::find()
        .filter(user::Column::Oid.eq(Uuid::from(user_oid)))
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::User))?;
    if user.version != expected_user_version {
        return Err(RbacManagementRepositoryError::UserVersionStale {
            current_version: user.version,
        });
    }
    let roles = lock_roles(txn, role_oids)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Role))?;
    let bindings = user_role::Entity::find()
        .filter(user_role::Column::UserId.eq(user.id))
        .filter(live_user_role())
        .filter(user_role::Column::RoleId.is_in(roles.iter().map(|role| role.id)))
        .lock_exclusive()
        .all(txn)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|binding| (binding.role_id, binding))
        .collect();
    Ok(LockedGrants {
        user_id: user.id,
        user_version: user.version,
        roles,
        bindings,
    })
}

impl RbacManagementRepositoryImpl {
    pub(crate) async fn user_role_assign(
        &self,
        command: AssignUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let LockedGrants {
            user_id,
            user_version: current,
            roles,
            bindings,
        } = lock_grants(
            &txn,
            &command.authority,
            command.user_oid,
            command.expected_user_version,
            &command.role_oids,
        )
        .await?;
        if let Some(disabled) = roles.iter().find(|role| !role.enabled) {
            return Err(RbacManagementRepositoryError::RoleDisabled {
                role_oid: disabled.oid,
            });
        }
        // Delegation ceiling is evaluated against the actor's authority before
        // this transaction adds any binding.
        let added: Vec<&LockedRole> = roles
            .iter()
            .filter(|role| !bindings.contains_key(&role.id))
            .collect();
        if !added.is_empty() {
            let added_permissions: BTreeSet<i64> = role_permission::Entity::find()
                .select_only()
                .column(role_permission::Column::ScopeId)
                .filter(role_permission::Column::RoleId.is_in(added.iter().map(|role| role.id)))
                .into_tuple::<i64>()
                .all(&txn)
                .await
                .map_err(storage)?
                .into_iter()
                .collect();
            delegation::ensure_delegable_permissions(&txn, &command.authority, &added_permissions)
                .await?;
        }
        let granted_by = actor_user_id(&txn, &command.authority)
            .await
            .map_err(storage)?;
        let mut granted: Vec<AuditRef> = Vec::with_capacity(added.len());
        let mut user_role_oids = Vec::with_capacity(roles.len());
        for role in &roles {
            if let Some(binding) = bindings.get(&role.id) {
                user_role_oids.push(UserRoleOid(binding.oid));
                continue;
            }
            let user_role_oid = UserRoleOid::new();
            user_role::ActiveModel {
                oid: Set(Uuid::from(user_role_oid)),
                user_id: Set(user_id),
                role_id: Set(role.id),
                granted_by_user_id: Set(granted_by),
                reason: Set(command.reason.clone()),
                enabled: Set(true),
                ..Default::default()
            }
            .insert(&txn)
            .await
            .map_err(storage)?;
            granted.push(role.audit_ref());
            user_role_oids.push(user_role_oid);
        }
        let version = if granted.is_empty() {
            current
        } else {
            // A real direct-grant change rotates the CAS token and permanently
            // withdraws every existing subject credential.
            authorization_lifecycle::withdraw_user_authority_in_txn(&txn, user_id)
                .await
                .map_err(storage)?
                .as_uuid()
        };
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserRoleGrant, Uuid::from(command.user_oid))
                .with_changes(|changes| {
                    changes.delta(AuditField::Roles, &granted, &[]);
                }),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(UserRoleMutationResult {
            user_oid: command.user_oid,
            user_version: version,
            user_role_oids,
            created_count: granted.len() as u32,
            revoked_count: 0,
        })
    }

    pub(crate) async fn user_role_revoke(
        &self,
        command: RevokeUserRolesTransaction,
    ) -> Result<UserRoleMutationResult, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let LockedGrants {
            user_id,
            user_version: current,
            roles,
            mut bindings,
        } = lock_grants(
            &txn,
            &command.authority,
            command.user_oid,
            command.expected_user_version,
            &command.role_oids,
        )
        .await?;
        let mut user_role_oids = Vec::with_capacity(roles.len());
        for role in &roles {
            let Some(binding) = bindings.remove(&role.id) else {
                return Err(RbacManagementRepositoryError::RoleNotAssigned { role_oid: role.oid });
            };
            user_role_oids.push(UserRoleOid(binding.oid));
            let now = chrono::Utc::now().into();
            let mut active: user_role::ActiveModel = binding.into();
            active.enabled = Set(false);
            active.revoked_at = Set(Some(now));
            active.version = Set(Uuid::new_v4());
            active.updated_at = Set(Some(now));
            active.update(&txn).await.map_err(storage)?;
        }
        let version = if user_role_oids.is_empty() {
            current
        } else {
            // Revoking a direct grant is a permanent boundary: running CAS plus
            // durable withdrawal prevents a remove/re-add cycle from reviving
            // old codes, refresh tokens or access tokens.
            authorization_lifecycle::withdraw_user_authority_in_txn(&txn, user_id)
                .await
                .map_err(storage)?
                .as_uuid()
        };
        let revoked: Vec<AuditRef> = roles.iter().map(LockedRole::audit_ref).collect();
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::UserRoleRevoke, Uuid::from(command.user_oid))
                .with_changes(|changes| {
                    changes.delta(AuditField::Roles, &[], &revoked);
                }),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(UserRoleMutationResult {
            user_oid: command.user_oid,
            user_version: version,
            user_role_oids,
            created_count: 0,
            revoked_count: roles.len() as u32,
        })
    }
}
