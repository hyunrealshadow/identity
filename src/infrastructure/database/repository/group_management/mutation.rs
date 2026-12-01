//! Transactional group writes.
//!
//! Lock order: existing authorization lifecycle lock, issuing client policy,
//! actor authority, group row, role rows, affected user rows, relation rows.
//! Every removal tombstones the old OID; every new grant inserts a fresh OID.
//! Group/relation versions are UUID change tokens; no numeric counters exist.

use std::collections::{BTreeMap, BTreeSet};

use identity_application::{
    authorization::ManagementAuthority,
    rbac::{
        AddGroupMemberTransaction, CreateGroupTransaction, DeleteGroupResult,
        DeleteGroupTransaction, GroupEntityKind, GroupManagementRepositoryError,
        GroupMembershipMutationResult, GroupRecord, GroupRoleMutationResult, GroupStateTransaction,
        RemoveGroupMemberTransaction, SetGroupRolesTransaction, UpdateGroupTransaction,
    },
};
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord, AuditRef, AuditTargetKind},
    authorization::ManagementScope,
    rbac::{GroupMembershipOid, GroupOid, GroupRoleOid, LocalizedMetadata, LocalizedTextError},
    user::UserOid,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, QueryTrait, Set, TransactionTrait,
    sea_query::{Expr, Func},
};
use uuid::Uuid;

use super::{
    GroupManagementRepositoryImpl,
    authority::{ensure_delegable_roles, lock_user_id, recheck_group_authority},
    query::{load_membership_by_oid, lock_group, to_record},
    support::{not_found, storage},
};
use crate::database::{
    entity::{group_membership, group_role, user, user_group},
    repository::{
        authorization_graph::{
            actor_user_id, bound_role_ids, enabled_role_ids, live_group_role, live_membership,
            lock_roles,
        },
        authorization_lifecycle::renew_user_version_in_txn,
        localized,
        management_authority::append_guarded_audit,
        rbac_management::audit::{role_refs, user_ref},
    },
};

fn invalid_localized(error: LocalizedTextError) -> GroupManagementRepositoryError {
    let field = match error {
        LocalizedTextError::InvalidLocale { .. } => "names.locale",
        LocalizedTextError::DuplicateLocale { .. }
        | LocalizedTextError::EmptyName { .. }
        | LocalizedTextError::TextTooLong { .. }
        | LocalizedTextError::TooManyEntries { .. } => "names",
    };
    GroupManagementRepositoryError::InvalidMetadata {
        field: field.to_owned(),
    }
}

fn check_version(current: Uuid, expected: Uuid) -> Result<(), GroupManagementRepositoryError> {
    if current != expected {
        return Err(GroupManagementRepositoryError::VersionConflict {
            current_version: current,
        });
    }
    Ok(())
}

/// Added and removed role ids for a requested role set. An identical set yields
/// two empty vectors, which is the caller's no-op signal and must not bump the
/// group version.
fn role_binding_changes(current: &BTreeSet<i64>, proposed: &BTreeSet<i64>) -> (Vec<i64>, Vec<i64>) {
    (
        proposed.difference(current).copied().collect(),
        current.difference(proposed).copied().collect(),
    )
}

/// A locked group and the actor's PRE-change delegation permissions.
struct GroupWrite {
    txn: DatabaseTransaction,
    group: user_group::Model,
    actor_permissions: BTreeSet<ManagementScope>,
}

impl GroupWrite {
    /// Delegation ceiling for handing out the group's current roles.
    async fn ensure_delegable(
        &self,
        authority: &ManagementAuthority,
    ) -> Result<(), GroupManagementRepositoryError> {
        ensure_delegable_roles(
            &self.txn,
            authority,
            &self.actor_permissions,
            bound_role_ids(self.group.id),
        )
        .await
    }
}

fn require_custom(group: &user_group::Model) -> Result<(), GroupManagementRepositoryError> {
    if group.built_in {
        return Err(GroupManagementRepositoryError::BuiltInProtected);
    }
    Ok(())
}

/// A locked group with its change token and modification time renewed.
fn renewed(group: user_group::Model) -> user_group::ActiveModel {
    let mut active: user_group::ActiveModel = group.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(Timestamp::now().into()));
    active
}

/// Tombstone columns shared by every revoked group relation.
macro_rules! revoke_relations {
    ($entity:ident, $condition:expr) => {
        $entity::Entity::update_many()
            .col_expr($entity::Column::Enabled, Expr::value(false))
            .col_expr($entity::Column::RevokedAt, Expr::current_timestamp())
            .col_expr(
                $entity::Column::Version,
                Func::cust("gen_random_uuid").into(),
            )
            .col_expr($entity::Column::UpdatedAt, Expr::current_timestamp())
            .filter($condition)
    };
}

impl GroupManagementRepositoryImpl {
    /// Open a group write: live authority, then the group row and its version.
    async fn begin_group_write(
        &self,
        authority: &ManagementAuthority,
        required: ManagementScope,
        group_oid: GroupOid,
        expected_version: Uuid,
    ) -> Result<GroupWrite, GroupManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let actor_permissions = recheck_group_authority(&txn, authority, required).await?;
        let group = lock_group(&txn, group_oid).await?;
        if matches!(
            required,
            ManagementScope::GroupsWrite
                | ManagementScope::GroupsDelete
                | ManagementScope::RoleAssignmentsWrite
        ) {
            // Definitions of built-in groups are immutable; their membership is
            // managed separately.
            require_custom(&group)?;
        }
        check_version(group.version, expected_version)?;
        Ok(GroupWrite {
            txn,
            group,
            actor_permissions,
        })
    }

    pub(crate) async fn group_create(
        &self,
        command: CreateGroupTransaction,
    ) -> Result<GroupRecord, GroupManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_group_authority(&txn, &command.authority, ManagementScope::GroupsWrite).await?;
        let metadata = LocalizedMetadata::canonicalize(command.names, command.descriptions)
            .map_err(invalid_localized)?;
        let (names, descriptions) = localized::encode_metadata(&metadata);
        let group = user_group::ActiveModel {
            oid: Set(Uuid::from(command.group_oid)),
            built_in: Set(false),
            name: Set(command.name),
            description: Set(command.description),
            names: Set(names),
            descriptions: Set(descriptions),
            enabled: Set(true),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::GroupCreate, Uuid::from(command.group_oid)),
        )
        .await?;
        let record = to_record(group)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn group_update(
        &self,
        command: UpdateGroupTransaction,
    ) -> Result<GroupRecord, GroupManagementRepositoryError> {
        let GroupWrite { txn, group, .. } = self
            .begin_group_write(
                &command.authority,
                ManagementScope::GroupsWrite,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        let current = to_record(group.clone())?;
        if command.name.is_none()
            && command.description.is_none()
            && command.names.is_none()
            && command.descriptions.is_none()
        {
            return Err(GroupManagementRepositoryError::EmptyUpdate);
        }
        let metadata = LocalizedMetadata::canonicalize(
            command.names.unwrap_or_else(|| current.names.clone()),
            command
                .descriptions
                .unwrap_or_else(|| current.descriptions.clone()),
        )
        .map_err(invalid_localized)?;
        let name = command.name.unwrap_or_else(|| current.name.clone());
        let description = command
            .description
            .unwrap_or_else(|| current.description.clone());
        if name == current.name
            && description == current.description
            && metadata.names == current.names
            && metadata.descriptions == current.descriptions
        {
            // Re-submitting the same definition is not a change. Metadata edits
            // never renew member authority.
            txn.commit().await.map_err(storage)?;
            return Ok(current);
        }
        let mut changes = AuditChanges::new();
        changes
            .diff(AuditField::Name, &current.name, &name)
            .diff(AuditField::Description, &current.description, &description)
            .diff(AuditField::Names, &current.names, &metadata.names)
            .diff(
                AuditField::Descriptions,
                &current.descriptions,
                &metadata.descriptions,
            );
        let (names, descriptions) = localized::encode_metadata(&metadata);
        let mut active = renewed(group);
        active.names = Set(names);
        active.descriptions = Set(descriptions);
        active.name = Set(name);
        active.description = Set(description);
        let group = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::GroupUpdate, Uuid::from(command.group_oid))
                .changes(changes),
        )
        .await?;
        let record = to_record(group)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn group_set_enabled(
        &self,
        command: GroupStateTransaction,
        enabled: bool,
    ) -> Result<GroupRecord, GroupManagementRepositoryError> {
        let write = self
            .begin_group_write(
                &command.authority,
                ManagementScope::GroupsWrite,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        if enabled && !write.group.enabled {
            write.ensure_delegable(&command.authority).await?;
        }
        let GroupWrite { txn, group, .. } = write;
        if group.enabled == enabled {
            txn.commit().await.map_err(storage)?;
            return to_record(group);
        }
        let mut active = renewed(group);
        active.enabled = Set(enabled);
        let group = active.update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::toggle(enabled, AuditAction::GroupEnable, AuditAction::GroupDisable),
                Uuid::from(command.group_oid),
            ),
        )
        .await?;
        let record = to_record(group)?;
        txn.commit().await.map_err(storage)?;
        Ok(record)
    }

    pub(crate) async fn group_delete(
        &self,
        command: DeleteGroupTransaction,
    ) -> Result<DeleteGroupResult, GroupManagementRepositoryError> {
        let GroupWrite { txn, group, .. } = self
            .begin_group_write(
                &command.authority,
                ManagementScope::GroupsDelete,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        // Delete the group's membership and role bindings, then the group row
        // itself. The audit record keeps its name, members, and roles.
        let mut changes = AuditChanges::new();
        let members = user::Entity::find()
            .select_only()
            .columns([user::Column::Oid, user::Column::Name])
            .filter(
                user::Column::Id.in_subquery(
                    group_membership::Entity::find()
                        .select_only()
                        .column(group_membership::Column::UserId)
                        .filter(group_membership::Column::GroupId.eq(group.id))
                        .filter(live_membership())
                        .into_query(),
                ),
            )
            .order_by_asc(user::Column::Name)
            .into_tuple::<(Uuid, String)>()
            .all(&txn)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|(oid, name)| AuditRef::new(AuditTargetKind::User, oid, name))
            .collect::<Vec<_>>();
        changes.delta(AuditField::Members, &[], &members);
        let role_ids = group_role::Entity::find()
            .select_only()
            .column(group_role::Column::RoleId)
            .filter(group_role::Column::GroupId.eq(group.id))
            .filter(live_group_role())
            .into_tuple::<i64>()
            .all(&txn)
            .await
            .map_err(storage)?;
        changes.delta(
            AuditField::Roles,
            &[],
            &role_refs(&txn, &role_ids).await.map_err(storage)?,
        );
        group_membership::Entity::delete_many()
            .filter(group_membership::Column::GroupId.eq(group.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        group_role::Entity::delete_many()
            .filter(group_role::Column::GroupId.eq(group.id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        let name = group.name.clone();
        user_group::Entity::delete_by_id(group.id)
            .exec(&txn)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::GroupDelete, Uuid::from(command.group_oid))
                .label(name)
                .changes(changes),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(DeleteGroupResult {
            group_oid: command.group_oid,
            deleted: true,
        })
    }

    pub(crate) async fn group_member_add(
        &self,
        command: AddGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupManagementRepositoryError> {
        let write = self
            .begin_group_write(
                &command.authority,
                ManagementScope::GroupMembersWrite,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        if !write.group.enabled {
            return Err(GroupManagementRepositoryError::GroupDisabled);
        }
        write.ensure_delegable(&command.authority).await?;
        let GroupWrite { txn, group, .. } = write;
        let user_id = lock_user_id(&txn, command.user_oid).await?;
        if lock_live_membership(&txn, group.id, user_id)
            .await?
            .is_some()
        {
            return Err(GroupManagementRepositoryError::MembershipAlreadyActive);
        }
        let membership_oid = GroupMembershipOid::new();
        group_membership::ActiveModel {
            oid: Set(Uuid::from(membership_oid)),
            group_id: Set(group.id),
            user_id: Set(user_id),
            granted_by_user_id: Set(actor_user_id(&txn, &command.authority)
                .await
                .map_err(storage)?),
            reason: Set(command.reason.clone()),
            enabled: Set(true),
            ..Default::default()
        }
        .insert(&txn)
        .await
        .map_err(storage)?;
        let group = renewed(group).update(&txn).await.map_err(storage)?;
        renew_user_version_in_txn(&txn, user_id)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::GroupMemberAdd, Uuid::from(command.group_oid))
                .changes(member_changes(&txn, command.user_oid, true).await?),
        )
        .await?;
        let membership = load_membership_by_oid(&txn, membership_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(GroupMembershipMutationResult {
            group_oid: command.group_oid,
            group_version: group.version,
            membership,
        })
    }

    pub(crate) async fn group_member_remove(
        &self,
        command: RemoveGroupMemberTransaction,
    ) -> Result<GroupMembershipMutationResult, GroupManagementRepositoryError> {
        let GroupWrite { txn, group, .. } = self
            .begin_group_write(
                &command.authority,
                ManagementScope::GroupMembersWrite,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        let user_id = lock_user_id(&txn, command.user_oid).await?;
        let membership = lock_live_membership(&txn, group.id, user_id)
            .await?
            .ok_or(GroupManagementRepositoryError::MembershipNotActive)?;
        let membership_oid = GroupMembershipOid(membership.oid);
        revoke_relations!(
            group_membership,
            group_membership::Column::Id.eq(membership.id)
        )
        .exec(&txn)
        .await
        .map_err(storage)?;
        let group = renewed(group).update(&txn).await.map_err(storage)?;
        renew_user_version_in_txn(&txn, user_id)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(
                AuditAction::GroupMemberRemove,
                Uuid::from(command.group_oid),
            )
            .changes(member_changes(&txn, command.user_oid, false).await?),
        )
        .await?;
        let membership = load_membership_by_oid(&txn, membership_oid).await?;
        txn.commit().await.map_err(storage)?;
        Ok(GroupMembershipMutationResult {
            group_oid: command.group_oid,
            group_version: group.version,
            membership,
        })
    }

    pub(crate) async fn group_roles_set(
        &self,
        command: SetGroupRolesTransaction,
    ) -> Result<GroupRoleMutationResult, GroupManagementRepositoryError> {
        let GroupWrite {
            txn,
            group,
            actor_permissions,
        } = self
            .begin_group_write(
                &command.authority,
                ManagementScope::RoleAssignmentsWrite,
                command.group_oid,
                command.expected_version,
            )
            .await?;
        let roles = lock_roles(&txn, &command.role_oids)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(GroupEntityKind::Role))?;
        if let Some(disabled) = roles.iter().find(|role| !role.enabled) {
            return Err(GroupManagementRepositoryError::RoleDisabled {
                role_oid: disabled.oid,
            });
        }
        let current: BTreeMap<i64, i64> = group_role::Entity::find()
            .filter(group_role::Column::GroupId.eq(group.id))
            .filter(live_group_role())
            .lock_exclusive()
            .all(&txn)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|binding| (binding.role_id, binding.id))
            .collect();
        let proposed_ids: BTreeSet<i64> = roles.iter().map(|role| role.id).collect();
        let current_ids: BTreeSet<i64> = current.keys().copied().collect();
        let (added_ids, removed_ids) = role_binding_changes(&current_ids, &proposed_ids);
        let role_oids = roles.iter().map(|role| role.oid).collect();
        if added_ids.is_empty() && removed_ids.is_empty() {
            txn.commit().await.map_err(storage)?;
            return Ok(GroupRoleMutationResult {
                group_oid: command.group_oid,
                group_version: group.version,
                role_oids,
                added_count: 0,
                removed_count: 0,
            });
        }
        ensure_delegable_roles(
            &txn,
            &command.authority,
            &actor_permissions,
            enabled_role_ids(added_ids.iter().copied()),
        )
        .await?;
        let granted_by = actor_user_id(&txn, &command.authority)
            .await
            .map_err(storage)?;
        if !removed_ids.is_empty() {
            let bindings = removed_ids.iter().filter_map(|id| current.get(id)).copied();
            revoke_relations!(group_role, group_role::Column::Id.is_in(bindings))
                .exec(&txn)
                .await
                .map_err(storage)?;
        }
        if !added_ids.is_empty() {
            group_role::Entity::insert_many(added_ids.iter().map(|role_id| {
                group_role::ActiveModel {
                    oid: Set(Uuid::from(GroupRoleOid::new())),
                    group_id: Set(group.id),
                    role_id: Set(*role_id),
                    granted_by_user_id: Set(granted_by),
                    reason: Set(command.reason.clone()),
                    enabled: Set(true),
                    ..Default::default()
                }
            }))
            .exec_without_returning(&txn)
            .await
            .map_err(storage)?;
        }
        let mut role_changes = AuditChanges::new();
        role_changes.delta(
            AuditField::Roles,
            &role_refs(&txn, &added_ids).await.map_err(storage)?,
            &role_refs(&txn, &removed_ids).await.map_err(storage)?,
        );
        let group = renewed(group).update(&txn).await.map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::GroupRoleUpdate, Uuid::from(command.group_oid))
                .changes(role_changes),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(GroupRoleMutationResult {
            group_oid: command.group_oid,
            group_version: group.version,
            role_oids,
            added_count: u32::try_from(added_ids.len()).unwrap_or(u32::MAX),
            removed_count: u32::try_from(removed_ids.len()).unwrap_or(u32::MAX),
        })
    }
}

async fn lock_live_membership(
    txn: &DatabaseTransaction,
    group_id: i64,
    user_id: i64,
) -> Result<Option<group_membership::Model>, GroupManagementRepositoryError> {
    group_membership::Entity::find()
        .filter(group_membership::Column::GroupId.eq(group_id))
        .filter(group_membership::Column::UserId.eq(user_id))
        .filter(live_membership())
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)
}

/// The membership change of one user, labelled with the user's name.
async fn member_changes(
    txn: &DatabaseTransaction,
    user_oid: UserOid,
    added: bool,
) -> Result<AuditChanges, GroupManagementRepositoryError> {
    let member = user_ref(txn, Uuid::from(user_oid)).await.map_err(storage)?;
    let mut changes = AuditChanges::new();
    if added {
        changes.delta(AuditField::Members, &[member], &[]);
    } else {
        changes.delta(AuditField::Members, &[], &[member]);
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use identity_application::rbac::GroupManagementRepositoryError;
    use sea_orm::DbErr;

    use super::role_binding_changes;
    use crate::database::repository::authorization_lifecycle::RecoverableAdminError;

    #[test]
    fn identical_role_sets_are_a_noop() {
        let current: BTreeSet<i64> = [1, 2, 3].into_iter().collect();
        let proposed = current.clone();
        let (added, removed) = role_binding_changes(&current, &proposed);
        assert!(added.is_empty());
        assert!(removed.is_empty());

        let proposed: BTreeSet<i64> = [2, 3, 4].into_iter().collect();
        let (added, removed) = role_binding_changes(&current, &proposed);
        assert_eq!(added, vec![4]);
        assert_eq!(removed, vec![1]);
    }

    #[test]
    fn only_the_recovery_signal_maps_to_last_recovery_protection() {
        assert!(matches!(
            GroupManagementRepositoryError::from(
                RecoverableAdminError::LastRecoverableAdministrator
            ),
            GroupManagementRepositoryError::LastRecoveryProtected
        ));
        assert!(matches!(
            GroupManagementRepositoryError::from(RecoverableAdminError::Storage(DbErr::Custom(
                "connection reset".to_owned()
            ))),
            GroupManagementRepositoryError::Storage(_)
        ));
    }
}
