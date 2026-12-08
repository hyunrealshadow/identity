//! Trusted built-in RBAC definitions.
//!
//! This seed writes the built-in management scopes and the built-in RBAC
//! presets (`identity_domain::rbac::BUILT_IN_PRESETS`): ordinary roles with
//! explicit permission sets and the groups that grant them. Runtime CRUD never
//! edits these definitions. The seed:
//!
//! - derives scope identities only from the compiled management catalog;
//! - resolves a preset by its internal OID and refuses to adopt a non-built-in
//!   row that already occupies that identity;
//! - keeps fixed role-scope and group-role relations exact;
//! - never touches user group memberships or historical revoked relations;
//! - preserves identities while refreshing display text and fixed definitions.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use identity_domain::authorization::{
    ADMIN_PRESET, BUILT_IN_PRESETS, BuiltInPreset, LocalizedMetadata, LocalizedText,
    ManagementScope, OWNER_PRESET, RolePermissionOid, VIEWER_PRESET, built_in_permission_oid,
    catalog::{RENAMED_MANAGEMENT_SCOPES, RETIRED_MANAGEMENT_SCOPE_NAMES, validate_catalog},
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, DatabaseTransaction, DbErr,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use super::{
    Seed, oauth_resource,
    reconcile::{record_group_role_change, record_role_permission_change},
    scope::{copy_scope_relations, find_resource_scope_id, retire_built_in_scopes},
};
use crate::{
    application::error::{AppError, codes::rbac},
    database::{
        entity::{group_role, role, role_permission, scope, user_group},
        repository::{
            authorization::{graph::live_group_role, lifecycle as authorization_lifecycle},
            localized,
        },
    },
};

pub struct UnifiedRbacSeed;

impl UnifiedRbacSeed {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for UnifiedRbacSeed {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Seed for UnifiedRbacSeed {
    fn name(&self) -> &'static str {
        "unified_rbac"
    }

    #[tracing::instrument(
        skip_all,
        name = "db.seed",
        fields(db.system = "postgresql", seed = "unified_rbac")
    )]
    async fn run(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        let transaction = db.begin().await.map_err(AppError::internal)?;
        ensure_built_in_rbac(&transaction).await?;
        transaction.commit().await.map_err(AppError::internal)?;
        Ok(())
    }
}

/// Ensure every trusted scope association, role and group definition and its
/// fixed relations. Safe to run repeatedly and after a catalog version upgrade.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(db.system = "postgresql", db.operation = "ensure_built_in_rbac")
)]
pub async fn ensure_built_in_rbac(transaction: &DatabaseTransaction) -> Result<(), AppError> {
    authorization_lifecycle::lock_owner_lifecycle(transaction)
        .await
        .map_err(AppError::internal)?;
    validate_catalog().map_err(AppError::internal)?;

    let resource_oid = oauth_resource::graphql_resource_oid(transaction).await?;

    let mut scope_ids: BTreeMap<ManagementScope, i64> = BTreeMap::new();
    for scope in ManagementScope::ALL {
        let id = ensure_scope_id(transaction, resource_oid, scope).await?;
        scope_ids.insert(scope, id);
    }

    migrate_renamed_management_scopes(transaction, resource_oid, &scope_ids).await?;
    retire_management_scopes(transaction, resource_oid).await?;

    for preset in &BUILT_IN_PRESETS {
        let text = preset_text(preset)?;
        let role_id = ensure_role(transaction, preset.role_oid.as_uuid(), text.role).await?;
        ensure_role_permissions(transaction, role_id, preset, &scope_ids).await?;
        let group_id = ensure_group(transaction, preset.group_oid.as_uuid(), text.group).await?;
        ensure_group_role(transaction, group_id, role_id, preset.group_oid.as_uuid()).await?;
    }

    Ok(())
}

/// Migrate exact 1-to-1 built-in management renames onto the new scope rows
/// before [`retire_management_scopes`] deletes the old definitions.
async fn migrate_renamed_management_scopes(
    transaction: &DatabaseTransaction,
    resource_oid: Uuid,
    scope_ids: &BTreeMap<ManagementScope, i64>,
) -> Result<(), AppError> {
    for (old_code, new_scope) in RENAMED_MANAGEMENT_SCOPES {
        let Some(old_id) = find_resource_scope_id(transaction, resource_oid, old_code).await?
        else {
            continue;
        };
        let new_id = *scope_ids
            .get(&new_scope)
            .ok_or_else(|| internal("a built-in scope id is missing"))?;
        copy_scope_relations(transaction, old_id, new_id, new_scope.m2m_allowed()).await?;
    }
    Ok(())
}

/// Remove retired and obsolete built-in management scope definitions from an
/// existing database. Every role that still references one loses that
/// permission with version rotation, authority withdrawal and audit; client
/// assignments and consents follow through their cascading foreign keys and
/// trigger client authorization withdrawal.
async fn retire_management_scopes(
    transaction: &DatabaseTransaction,
    resource_oid: Uuid,
) -> Result<(), AppError> {
    let obsolete_ids = scope::Entity::find()
        .select_only()
        .column(scope::Column::Id)
        .filter(scope::Column::BuiltIn.eq(true))
        .filter(
            Condition::any()
                .add(scope::Column::Code.is_in(RETIRED_MANAGEMENT_SCOPE_NAMES))
                .add(
                    Condition::all()
                        .add(scope::Column::ResourceId.eq(resource_oid))
                        .add(scope::Column::Code.like("management.%"))
                        .add(
                            scope::Column::Code
                                .is_not_in(ManagementScope::ALL.map(|scope| scope.name())),
                        ),
                ),
        )
        .order_by_asc(scope::Column::Id)
        .into_tuple::<i64>()
        .all(transaction)
        .await
        .map_err(AppError::internal)?;
    retire_built_in_scopes(transaction, &obsolete_ids).await
}

fn internal(message: &'static str) -> AppError {
    AppError::internal(DbErr::Custom(message.to_owned()))
}

fn identity_conflict() -> AppError {
    rbac::error::BuiltInIdentityConflict::new().into()
}

/// Display text of one built-in preset's role and group.
struct PresetText {
    role: [&'static str; 4],
    group: [&'static str; 4],
}

/// Default and Simplified Chinese name and description, in that order:
/// `[name_en, name_zh, description_en, description_zh]`.
fn preset_text(preset: &BuiltInPreset) -> Result<PresetText, AppError> {
    if *preset == OWNER_PRESET {
        Ok(PresetText {
            role: [
                "Owner",
                "所有者",
                "Complete instance administration authority",
                "完整的实例管理权限",
            ],
            group: [
                "Owners",
                "所有者",
                "Grants the Owner role",
                "授予所有者角色",
            ],
        })
    } else if *preset == ADMIN_PRESET {
        Ok(PresetText {
            role: [
                "Administrator",
                "管理员",
                "Manages users, clients, resources and authorization within the instance",
                "管理实例中的用户、客户端、资源和授权",
            ],
            group: [
                "Administrators",
                "管理员",
                "Grants the Administrator role",
                "授予管理员角色",
            ],
        })
    } else if *preset == VIEWER_PRESET {
        Ok(PresetText {
            role: [
                "Viewer",
                "查看者",
                "Read-only access to instance management views",
                "只读访问实例管理视图",
            ],
            group: [
                "Viewers",
                "查看者",
                "Grants the Viewer role",
                "授予查看者角色",
            ],
        })
    } else {
        Err(internal("built-in preset has no display text"))
    }
}

fn localized_metadata(text: [&'static str; 4]) -> Result<LocalizedMetadata, AppError> {
    let [name_en, name_zh, description_en, description_zh] = text;
    LocalizedMetadata::canonicalize(
        vec![
            LocalizedText::new("en-US", name_en),
            LocalizedText::new("zh-CN", name_zh),
        ],
        vec![
            LocalizedText::new("en-US", description_en),
            LocalizedText::new("zh-CN", description_zh),
        ],
    )
    .map_err(AppError::internal)
}

async fn ensure_scope_id(
    transaction: &DatabaseTransaction,
    resource_oid: Uuid,
    management_scope: ManagementScope,
) -> Result<i64, AppError> {
    let scope = scope::Entity::find()
        .filter(scope::Column::Code.eq(management_scope.name()))
        .filter(scope::Column::ResourceId.eq(resource_oid))
        .one(transaction)
        .await
        .map_err(AppError::internal)?
        .ok_or_else(|| internal("a trusted management scope row is missing"))?;
    if !scope.built_in || scope.oid != built_in_permission_oid(management_scope).as_uuid() {
        return Err(identity_conflict());
    }
    Ok(scope.id)
}

/// Bring one built-in definition row to its compiled display text, refusing to
/// adopt a custom row that occupies its identity. Returns the row id. Roles and
/// groups share the definition columns.
macro_rules! ensure_definition {
    ($name:ident, $entity:ident) => {
        async fn $name(
            transaction: &DatabaseTransaction,
            oid: Uuid,
            text: [&'static str; 4],
        ) -> Result<i64, AppError> {
            let metadata = localized_metadata(text)?;
            let (names, descriptions) = localized::encode_metadata(&metadata);
            let name = metadata
                .base_name()
                .ok_or_else(|| internal("built-in metadata has no name"))?
                .to_owned();
            let description = metadata.base_description().unwrap_or_default().to_owned();
            let existing = $entity::Entity::find()
                .filter($entity::Column::Oid.eq(oid))
                .lock_exclusive()
                .one(transaction)
                .await
                .map_err(AppError::internal)?;
            let Some(existing) = existing else {
                return Ok($entity::ActiveModel {
                    oid: Set(oid),
                    name: Set(name),
                    description: Set(description),
                    names: Set(names),
                    descriptions: Set(descriptions),
                    built_in: Set(true),
                    ..Default::default()
                }
                .insert(transaction)
                .await
                .map_err(AppError::internal)?
                .id);
            };
            if !existing.built_in {
                return Err(identity_conflict());
            }
            let id = existing.id;
            if !existing.enabled
                || existing.name != name
                || existing.description != description
                || existing.names != names
                || existing.descriptions != descriptions
            {
                let mut active: $entity::ActiveModel = existing.into();
                active.enabled = Set(true);
                active.name = Set(name);
                active.description = Set(description);
                active.names = Set(names);
                active.descriptions = Set(descriptions);
                active.version = Set(Uuid::new_v4());
                active.updated_at = Set(Some(Timestamp::now().into()));
                active
                    .update(transaction)
                    .await
                    .map_err(AppError::internal)?;
            }
            Ok(id)
        }
    };
}

ensure_definition!(ensure_role, role);
ensure_definition!(ensure_group, user_group);

async fn ensure_role_permissions(
    transaction: &DatabaseTransaction,
    role_id: i64,
    preset: &BuiltInPreset,
    scope_ids: &BTreeMap<ManagementScope, i64>,
) -> Result<(), AppError> {
    let desired: BTreeSet<i64> = preset
        .permissions
        .iter()
        .map(|scope| {
            scope_ids
                .get(scope)
                .copied()
                .ok_or_else(|| internal("a built-in scope id is missing"))
        })
        .collect::<Result<_, AppError>>()?;
    let current: BTreeSet<i64> = role_permission::Entity::find()
        .select_only()
        .column(role_permission::Column::ScopeId)
        .filter(role_permission::Column::RoleId.eq(role_id))
        .into_tuple::<i64>()
        .all(transaction)
        .await
        .map_err(AppError::internal)?
        .into_iter()
        .collect();
    if current == desired {
        return Ok(());
    }

    role_permission::Entity::delete_many()
        .filter(role_permission::Column::RoleId.eq(role_id))
        .filter(role_permission::Column::ScopeId.is_not_in(desired.iter().copied()))
        .exec(transaction)
        .await
        .map_err(AppError::internal)?;
    for scope_id in desired.difference(&current) {
        role_permission::ActiveModel {
            oid: Set(RolePermissionOid::new(Uuid::new_v4()).as_uuid()),
            role_id: Set(role_id),
            scope_id: Set(*scope_id),
            ..Default::default()
        }
        .insert(transaction)
        .await
        .map_err(AppError::internal)?;
    }
    record_role_permission_change(transaction, role_id, preset.role_oid.as_uuid()).await
}

async fn ensure_group_role(
    transaction: &DatabaseTransaction,
    group_id: i64,
    role_id: i64,
    group_oid: Uuid,
) -> Result<(), AppError> {
    let bindings = group_role::Entity::find()
        .filter(group_role::Column::GroupId.eq(group_id))
        .filter(live_group_role())
        .lock_exclusive()
        .all(transaction)
        .await
        .map_err(AppError::internal)?;

    let mut has_target = false;
    let mut changed = false;
    for binding in bindings {
        if binding.role_id == role_id {
            has_target = true;
            continue;
        }
        let now = Timestamp::now().into();
        let mut active: group_role::ActiveModel = binding.into();
        active.enabled = Set(false);
        active.revoked_at = Set(Some(now));
        active.version = Set(Uuid::new_v4());
        active.updated_at = Set(Some(now));
        active
            .update(transaction)
            .await
            .map_err(AppError::internal)?;
        changed = true;
    }

    if !has_target {
        group_role::ActiveModel {
            oid: Set(Uuid::new_v4()),
            group_id: Set(group_id),
            role_id: Set(role_id),
            reason: Set("built_in_definition".to_owned()),
            enabled: Set(true),
            ..Default::default()
        }
        .insert(transaction)
        .await
        .map_err(AppError::internal)?;
        changed = true;
    }

    if changed {
        record_group_role_change(transaction, group_id, group_oid).await?;
    }
    Ok(())
}
