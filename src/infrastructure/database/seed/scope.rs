use identity_domain::audit::AuditAction;

use async_trait::async_trait;
use identity_domain::authorization::{built_in_permission_oid, catalog::ManagementScope};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, ConnectionTrait, DatabaseConnection,
    DatabaseTransaction, DbErr, EntityTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, Set,
    TransactionTrait,
    sea_query::{Expr, ExprTrait, Func, OnConflict, Query},
};
use serde_json::json;
use uuid::Uuid;

use super::{
    Seed, oauth_resource,
    reconcile::{record_client_change, record_role_permission_change},
};
use crate::{
    application::error::{
        AppError,
        codes::{authorization, rbac},
    },
    domain::protocol::{ApiScope, claim::StandardScopes, is_scope_pattern, scope_pattern_matches},
    infrastructure::database::{
        entity::{
            client, client_authorization, client_scope, role, role_permission, scope,
            scope::{Column as ScopeColumn, Entity as ScopeEntity},
            user_client_consent,
        },
        repository::{
            authorization::lifecycle as authorization_lifecycle,
            oauth_grant::withdrawal::withdraw_artifacts,
        },
    },
};

pub struct BuiltInScopeDefinition {
    pub code: &'static str,
    pub name: &'static str,
    pub name_zh_cn: &'static str,
    pub description: &'static str,
    pub description_zh_cn: &'static str,
}

pub const BUILT_IN_OPENID_CONNECT_SCOPES: &[BuiltInScopeDefinition] = &[
    BuiltInScopeDefinition {
        code: StandardScopes::OPENID,
        name: "OpenID",
        name_zh_cn: "OpenID",
        description: "Identifies your account so you can sign in to the application",
        description_zh_cn: "识别你的账户并登录应用",
    },
    BuiltInScopeDefinition {
        code: StandardScopes::PROFILE,
        name: "Profile",
        name_zh_cn: "个人资料",
        description: "Provides your basic profile information to the application",
        description_zh_cn: "向应用提供你的基本个人资料",
    },
    BuiltInScopeDefinition {
        code: StandardScopes::EMAIL,
        name: "Email",
        name_zh_cn: "邮箱",
        description: "Provides your email address and verification status to the application",
        description_zh_cn: "向应用提供你的邮箱地址和验证状态",
    },
    BuiltInScopeDefinition {
        code: StandardScopes::ADDRESS,
        name: "Address",
        name_zh_cn: "地址",
        description: "Provides your postal address to the application",
        description_zh_cn: "向应用提供你的邮寄地址",
    },
    BuiltInScopeDefinition {
        code: StandardScopes::PHONE,
        name: "Phone",
        name_zh_cn: "电话",
        description: "Provides your phone number and verification status to the application",
        description_zh_cn: "向应用提供你的电话号码和验证状态",
    },
    BuiltInScopeDefinition {
        code: StandardScopes::OFFLINE_ACCESS,
        name: "Offline Access",
        name_zh_cn: "离线访问",
        description: "Maintains authorized access while you are not using the application",
        description_zh_cn: "在你未使用应用时继续使用已授权的权限",
    },
    BuiltInScopeDefinition {
        code: ApiScope::SELF_WRITE,
        name: "Write user profile",
        name_zh_cn: "修改用户资料",
        description: "Update your profile, account identifiers, and MFA settings",
        description_zh_cn: "修改个人资料、账户标识和多因素认证设置",
    },
    BuiltInScopeDefinition {
        code: ApiScope::SELF_READ,
        name: "Read user profile",
        name_zh_cn: "查看用户资料",
        description: "Read your profile, groups, roles, permissions, and security status",
        description_zh_cn: "查看个人资料、用户组、角色、权限和安全状态",
    },
    BuiltInScopeDefinition {
        code: ApiScope::SESSION_REVOKE,
        name: "Revoke sessions",
        name_zh_cn: "撤销会话",
        description: "Enables ending sign-in sessions you no longer need",
        description_zh_cn: "结束不再需要的登录状态",
    },
    BuiltInScopeDefinition {
        code: ApiScope::SESSION_READ,
        name: "Read sessions",
        name_zh_cn: "查看会话",
        description: "Provides information about your sign-in sessions",
        description_zh_cn: "查看你的登录状态信息",
    },
    BuiltInScopeDefinition {
        code: ApiScope::PASSWORD_CHANGE,
        name: "Change password",
        name_zh_cn: "修改密码",
        description: "Allows you to change your password",
        description_zh_cn: "修改你的密码",
    },
];

/// Protocol and identity scopes are global, so they keep `resource_id` NULL.
/// Every business/API scope belongs to the reserved GraphQL resource.
pub(crate) fn is_protocol_scope_code(code: &str) -> bool {
    matches!(
        code,
        StandardScopes::OPENID
            | StandardScopes::PROFILE
            | StandardScopes::EMAIL
            | StandardScopes::ADDRESS
            | StandardScopes::PHONE
            | StandardScopes::OFFLINE_ACCESS
    )
}

pub(crate) fn builtin_scope_resource_id(code: &str, graphql_resource_id: i64) -> Option<i64> {
    (!is_protocol_scope_code(code)).then_some(graphql_resource_id)
}

/// Resolve a trusted built-in scope within its ownership boundary. A duplicate
/// API code registered under another resource is deliberately invisible here.
pub(crate) async fn find_builtin_scope_id(
    db: &impl ConnectionTrait,
    code: &str,
    graphql_resource_id: i64,
) -> Result<Option<i64>, AppError> {
    let mut query = ScopeEntity::find().filter(ScopeColumn::Code.eq(code));
    query = match builtin_scope_resource_id(code, graphql_resource_id) {
        Some(resource_id) => query.filter(ScopeColumn::ResourceId.eq(resource_id)),
        None => query.filter(ScopeColumn::ResourceId.is_null()),
    };
    Ok(query
        .one(db)
        .await
        .map_err(AppError::internal)?
        .filter(|row| row.built_in)
        .map(|row| row.id))
}

/// Every concrete built-in scope definition. Wildcard selectors are input
/// syntax only and are never persisted as `scope.code` rows.
fn trusted_concrete_scope_codes() -> impl Iterator<Item = &'static str> {
    BUILT_IN_OPENID_CONNECT_SCOPES
        .iter()
        .map(|definition| definition.code)
        .chain(ManagementScope::ALL.into_iter().map(|scope| scope.name()))
}

fn unresolved_scope_error(selector: &str) -> AppError {
    AppError::internal(DbErr::Custom(format!(
        "trusted scope selector {selector} has no concrete definitions"
    )))
}

/// Resolve exact codes and trusted selectors to concrete, resource-owned scope
/// IDs. Selectors expand only against the compiled catalog; duplicate codes under
/// another resource never participate.
pub(crate) async fn resolve_builtin_scope_ids<S: AsRef<str>>(
    db: &impl ConnectionTrait,
    selectors: &[S],
    graphql_resource_id: i64,
) -> Result<Vec<i64>, AppError> {
    let mut ids = Vec::new();
    for selector in selectors {
        let selector = selector.as_ref();
        if selector.contains('*') {
            if !is_scope_pattern(selector) {
                return Err(unresolved_scope_error(selector));
            }
            let mut matched = false;
            for code in trusted_concrete_scope_codes()
                .filter(|candidate| scope_pattern_matches(selector, candidate))
            {
                matched = true;
                let id = find_builtin_scope_id(db, code, graphql_resource_id)
                    .await?
                    .ok_or_else(|| unresolved_scope_error(selector))?;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            if !matched {
                return Err(unresolved_scope_error(selector));
            }
        } else {
            let id = find_builtin_scope_id(db, selector, graphql_resource_id)
                .await?
                .ok_or_else(|| unresolved_scope_error(selector))?;
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    Ok(ids)
}

/// Presentation metadata is deliberately local to the seed and keyed by the
/// trusted enum. The names themselves come only from `ManagementScope`.
pub(crate) fn management_name(scope: ManagementScope) -> &'static str {
    match scope {
        ManagementScope::UsersRead => "Read users",
        ManagementScope::UsersWrite => "Manage users",
        ManagementScope::SessionsRead => "Read sessions",
        ManagementScope::ClientsRead => "Read clients",
        ManagementScope::ClientsWrite => "Manage clients",
        ManagementScope::ClientsDelete => "Delete clients",
        ManagementScope::ClientCredentialsRead => "Read client credentials",
        ManagementScope::ClientCredentialsWrite => "Manage client credentials",
        ManagementScope::ClientCredentialsRevoke => "Revoke client credentials",
        ManagementScope::ResourcesRead => "Read resources",
        ManagementScope::ResourcesWrite => "Write resources",
        ManagementScope::ScopesRead => "Read scopes",
        ManagementScope::ScopesWrite => "Write scopes",
        ManagementScope::SettingsRead => "Read settings",
        ManagementScope::ProtocolSettingsWrite => "Write protocol settings",
        ManagementScope::AuthenticationSettingsWrite => "Write authentication settings",
        ManagementScope::SessionSettingsWrite => "Write session settings",
        ManagementScope::EmailSettingsRead => "Read email settings",
        ManagementScope::EmailSettingsWrite => "Write email settings",
        ManagementScope::EmailTemplatesWrite => "Write email templates",
        ManagementScope::KeysRead => "Read keys",
        ManagementScope::KeysWrite => "Manage keys",
        ManagementScope::KeysRevoke => "Revoke keys",
        ManagementScope::AuditRead => "Read audit events",
        ManagementScope::PseudonymsConvert => "Convert pseudonyms",
        ManagementScope::RolesRead => "Read roles",
        ManagementScope::RolesWrite => "Write roles",
        ManagementScope::RoleAssignmentsRead => "Read role assignments",
        ManagementScope::RoleAssignmentsWrite => "Write role assignments",
        ManagementScope::GroupsRead => "Read user groups",
        ManagementScope::GroupsWrite => "Manage user groups",
        ManagementScope::GroupsDelete => "Delete user groups",
        ManagementScope::GroupMembersRead => "Read group members",
        ManagementScope::GroupMembersWrite => "Manage group members",
        ManagementScope::PermissionDelegate => "Delegate permission",
    }
}

pub(crate) fn management_name_zh_cn(scope: ManagementScope) -> &'static str {
    match scope {
        ManagementScope::UsersRead => "读取用户",
        ManagementScope::UsersWrite => "管理用户",
        ManagementScope::SessionsRead => "读取登录会话",
        ManagementScope::ClientsRead => "读取客户端",
        ManagementScope::ClientsWrite => "管理客户端",
        ManagementScope::ClientsDelete => "删除客户端",
        ManagementScope::ClientCredentialsRead => "读取客户端凭据",
        ManagementScope::ClientCredentialsWrite => "管理客户端凭据",
        ManagementScope::ClientCredentialsRevoke => "撤销客户端凭据",
        ManagementScope::ResourcesRead => "读取 API 资源",
        ManagementScope::ResourcesWrite => "维护 API 资源",
        ManagementScope::ScopesRead => "读取 scope 目录",
        ManagementScope::ScopesWrite => "维护 scope 目录",
        ManagementScope::SettingsRead => "读取实例设置",
        ManagementScope::ProtocolSettingsWrite => "维护协议设置",
        ManagementScope::AuthenticationSettingsWrite => "维护身份验证设置",
        ManagementScope::SessionSettingsWrite => "维护会话设置",
        ManagementScope::EmailSettingsRead => "读取邮件设置",
        ManagementScope::EmailSettingsWrite => "维护邮件设置",
        ManagementScope::EmailTemplatesWrite => "维护邮件模板",
        ManagementScope::KeysRead => "读取密钥",
        ManagementScope::KeysWrite => "管理密钥",
        ManagementScope::KeysRevoke => "撤销密钥",
        ManagementScope::AuditRead => "读取安全审计",
        ManagementScope::PseudonymsConvert => "转换假名",
        ManagementScope::RolesRead => "读取角色",
        ManagementScope::RolesWrite => "维护角色",
        ManagementScope::RoleAssignmentsRead => "读取角色分配",
        ManagementScope::RoleAssignmentsWrite => "维护角色分配",
        ManagementScope::GroupsRead => "查看用户组",
        ManagementScope::GroupsWrite => "管理用户组",
        ManagementScope::GroupsDelete => "删除用户组",
        ManagementScope::GroupMembersRead => "查看组成员",
        ManagementScope::GroupMembersWrite => "管理组成员",
        ManagementScope::PermissionDelegate => "委派权限",
    }
}

pub(crate) fn management_description_zh_cn(scope: ManagementScope) -> &'static str {
    match scope {
        ManagementScope::UsersRead => "读取用户和用户管理详情",
        ManagementScope::UsersWrite => "创建、更新、启用、停用或解锁用户",
        ManagementScope::SessionsRead => "读取跨用户会话",
        ManagementScope::ClientsRead => "读取 OAuth 客户端配置",
        ManagementScope::ClientsWrite => "创建、更新、启用、停用客户端或分配客户端范围",
        ManagementScope::ClientsDelete => "删除 OAuth 客户端",
        ManagementScope::ClientCredentialsRead => "读取客户端凭据元数据",
        ManagementScope::ClientCredentialsWrite => "创建或轮换客户端凭据",
        ManagementScope::ClientCredentialsRevoke => "撤销客户端凭据",
        ManagementScope::ResourcesRead => "读取 API 资源",
        ManagementScope::ResourcesWrite => "创建、更新、启用或停用 API 资源",
        ManagementScope::ScopesRead => "读取 scope 目录",
        ManagementScope::ScopesWrite => "创建或更新非保留 scope",
        ManagementScope::SettingsRead => "读取常规、协议、身份验证和会话设置",
        ManagementScope::ProtocolSettingsWrite => "更新 OAuth 与 OpenID Connect 协议设置",
        ManagementScope::AuthenticationSettingsWrite => "更新密码与登录设置",
        ManagementScope::SessionSettingsWrite => "更新会话设置",
        ManagementScope::EmailSettingsRead => "读取邮件设置和模板",
        ManagementScope::EmailSettingsWrite => "更新邮件投递与策略并发送测试邮件",
        ManagementScope::EmailTemplatesWrite => "更新邮件模板并用草稿发送测试邮件",
        ManagementScope::KeysRead => "读取签名密钥和数据加密密钥的元数据",
        ManagementScope::KeysWrite => "添加或轮换签名密钥与数据加密密钥",
        ManagementScope::KeysRevoke => "撤销签名密钥和数据加密密钥",
        ManagementScope::AuditRead => "读取安全审计事件",
        ManagementScope::PseudonymsConvert => "在用户或会话 ID 与其日志假名之间转换",
        ManagementScope::RolesRead => "读取业务角色",
        ManagementScope::RolesWrite => "创建或更新业务角色及其权限",
        ManagementScope::RoleAssignmentsRead => "读取用户及用户组角色分配",
        ManagementScope::RoleAssignmentsWrite => "分配或撤销用户及用户组角色",
        ManagementScope::GroupsRead => "读取用户组",
        ManagementScope::GroupsWrite => "创建、更新、启用或停用用户组",
        ManagementScope::GroupsDelete => "删除用户组",
        ManagementScope::GroupMembersRead => "读取用户组成员",
        ManagementScope::GroupMembersWrite => "增加或移除用户组成员",
        ManagementScope::PermissionDelegate => "委派本人尚未持有的已登记权限",
    }
}

pub struct BuiltInScopeSeed;

#[async_trait]
impl Seed for BuiltInScopeSeed {
    fn name(&self) -> &'static str {
        "built_in_scopes"
    }

    async fn run(&self, db: &DatabaseConnection) -> Result<(), AppError> {
        ensure_built_in_scopes(db).await
    }
}

pub async fn ensure_built_in_scopes(db: &DatabaseConnection) -> Result<(), AppError> {
    let transaction = db.begin().await.map_err(AppError::internal)?;

    let graphql_resource_id = oauth_resource::graphql_resource_id(&transaction).await?;
    rename_built_in_scopes(&transaction, graphql_resource_id).await?;
    let splits = pending_scope_splits(&transaction, graphql_resource_id).await?;

    for definition in BUILT_IN_OPENID_CONNECT_SCOPES {
        upsert_scope(
            &transaction,
            ScopeUpsert {
                resource_id: builtin_scope_resource_id(definition.code, graphql_resource_id),
                canonical_oid: None,
                code: definition.code,
                name: definition.name,
                name_zh_cn: definition.name_zh_cn,
                description: definition.description,
                description_zh_cn: definition.description_zh_cn,
            },
        )
        .await?;
    }

    for management_scope in ManagementScope::ALL {
        upsert_scope(
            &transaction,
            ScopeUpsert {
                resource_id: Some(graphql_resource_id),
                canonical_oid: Some(built_in_permission_oid(management_scope).as_uuid()),
                code: management_scope.name(),
                name: management_name(management_scope),
                name_zh_cn: management_name_zh_cn(management_scope),
                description: management_scope.description(),
                description_zh_cn: management_description_zh_cn(management_scope),
            },
        )
        .await?;
    }

    apply_scope_splits(&transaction, graphql_resource_id, splits).await?;
    retire_obsolete_built_in_scopes(&transaction, graphql_resource_id).await?;

    transaction.commit().await.map_err(AppError::internal)?;
    Ok(())
}

/// Former self-service codes. `user.read`, `user.write` and `session.read` now
/// name management scopes, so these rows must move away before the management
/// rows take their codes.
const RENAMED_SELF_SERVICE_SCOPES: [(&str, &str); 7] = [
    ("user.read", ApiScope::SELF_READ),
    ("user.write", ApiScope::SELF_WRITE),
    ("account.read", ApiScope::SELF_READ),
    ("account.update", ApiScope::SELF_WRITE),
    ("session.read", ApiScope::SESSION_READ),
    ("session.revoke", ApiScope::SESSION_REVOKE),
    ("password.change", ApiScope::PASSWORD_CHANGE),
];

/// Former management codes that did not simply carry the `management.` prefix.
const RENAMED_MANAGEMENT_SCOPES: [(&str, ManagementScope); 2] = [
    (
        "management.group_membership.read",
        ManagementScope::GroupMembersRead,
    ),
    (
        "management.group_membership.write",
        ManagementScope::GroupMembersWrite,
    ),
];

/// Codes whose authority later moved to several scopes, with every scope that
/// now covers a part of it.
const SPLIT_MANAGEMENT_SCOPES: [(&str, &[ManagementScope]); 3] = [
    ("setting.read", &[ManagementScope::EmailSettingsRead]),
    ("setting.write", &SETTING_WRITE_SCOPES),
    ("management.setting.write", &SETTING_WRITE_SCOPES),
];

const SETTING_WRITE_SCOPES: [ManagementScope; 5] = [
    ManagementScope::ProtocolSettingsWrite,
    ManagementScope::AuthenticationSettingsWrite,
    ManagementScope::SessionSettingsWrite,
    ManagementScope::EmailSettingsWrite,
    ManagementScope::EmailTemplatesWrite,
];

/// One scope taking over part of the authority of the stored row `from_id`.
struct ScopeSplit {
    from_id: i64,
    successor: ManagementScope,
}

/// The splits this database has not gone through: the former scope is stored
/// and the successor is not. Read before the catalog rows are written, so a
/// successor that an administrator later removes from a role stays removed.
async fn pending_scope_splits(
    transaction: &DatabaseTransaction,
    graphql_resource_id: i64,
) -> Result<Vec<ScopeSplit>, AppError> {
    let mut splits = Vec::new();
    for (code, successors) in SPLIT_MANAGEMENT_SCOPES {
        let Some(from_id) = find_builtin_scope_id(transaction, code, graphql_resource_id).await?
        else {
            continue;
        };
        for successor in successors.iter().copied() {
            if find_builtin_scope_id(transaction, successor.name(), graphql_resource_id)
                .await?
                .is_none()
            {
                splits.push(ScopeSplit { from_id, successor });
            }
        }
    }
    Ok(splits)
}

/// Give every role, client and consent that holds a split scope its successors,
/// so an upgrade changes nobody's access.
async fn apply_scope_splits(
    transaction: &DatabaseTransaction,
    graphql_resource_id: i64,
    splits: Vec<ScopeSplit>,
) -> Result<(), AppError> {
    if splits.is_empty() {
        return Ok(());
    }
    authorization_lifecycle::lock_owner_lifecycle(transaction)
        .await
        .map_err(AppError::internal)?;
    let mut sources = Vec::new();
    for ScopeSplit { from_id, successor } in splits {
        let successor_id =
            find_builtin_scope_id(transaction, successor.name(), graphql_resource_id)
                .await?
                .ok_or_else(|| unresolved_scope_error(successor.name()))?;
        copy_scope_relations(transaction, from_id, successor_id, successor.m2m_allowed()).await?;
        if !sources.contains(&from_id) {
            sources.push(from_id);
        }
    }
    let (roles, clients) = scope_holders(transaction, &sources).await?;
    for (role_id, role_oid) in roles {
        record_role_permission_change(transaction, role_id, role_oid).await?;
    }
    for (client_id, client_oid) in clients {
        record_client_change(
            transaction,
            client_id,
            client_oid,
            AuditAction::ClientScopeUpdate,
        )
        .await?;
    }
    Ok(())
}

/// Row and stable identities of the roles or clients holding a scope.
type ScopeHolders = Vec<(i64, Uuid)>;

/// Every role and every client that references one of `scope_ids`.
async fn scope_holders(
    transaction: &DatabaseTransaction,
    scope_ids: &[i64],
) -> Result<(ScopeHolders, ScopeHolders), AppError> {
    let scopes = || scope_ids.iter().copied();
    let clients = client::Entity::find()
        .select_only()
        .columns([client::Column::Id, client::Column::Oid])
        .filter(
            client::Column::Id.in_subquery(
                client_scope::Entity::find()
                    .select_only()
                    .column(client_scope::Column::ClientId)
                    .filter(client_scope::Column::ScopeId.is_in(scopes()))
                    .into_query(),
            ),
        )
        .order_by_asc(client::Column::Id)
        .into_tuple::<(i64, Uuid)>()
        .all(transaction)
        .await
        .map_err(AppError::internal)?;
    let roles = role::Entity::find()
        .select_only()
        .columns([role::Column::Id, role::Column::Oid])
        .filter(
            role::Column::Id.in_subquery(
                role_permission::Entity::find()
                    .select_only()
                    .column(role_permission::Column::RoleId)
                    .filter(role_permission::Column::ScopeId.is_in(scopes()))
                    .into_query(),
            ),
        )
        .order_by_asc(role::Column::Id)
        .into_tuple::<(i64, Uuid)>()
        .all(transaction)
        .await
        .map_err(AppError::internal)?;
    Ok((roles, clients))
}

/// Move built-in scopes of an existing database to their current codes, keeping
/// the rows so that roles, clients and consents stay attached.
///
/// Credentials record scopes by code. Because some old self-service codes now
/// name management scopes, every credential issued under the old codes is
/// withdrawn; people sign in again.
async fn rename_built_in_scopes(
    transaction: &DatabaseTransaction,
    graphql_resource_id: i64,
) -> Result<(), AppError> {
    let mut renamed = false;
    for (old_code, new_code) in RENAMED_SELF_SERVICE_SCOPES {
        renamed |=
            rename_built_in_scope(transaction, graphql_resource_id, old_code, new_code, None)
                .await?;
    }
    let prefixed = ManagementScope::ALL
        .into_iter()
        .map(|scope| (format!("management.{}", scope.name()), scope));
    let former = RENAMED_MANAGEMENT_SCOPES
        .into_iter()
        .map(|(old_code, scope)| (old_code.to_owned(), scope));
    for (old_code, scope) in prefixed.chain(former) {
        renamed |= rename_built_in_scope(
            transaction,
            graphql_resource_id,
            &old_code,
            scope.name(),
            Some(scope),
        )
        .await?;
    }
    if renamed {
        withdraw_artifacts(
            transaction,
            Condition::all()
                .add(client_authorization::Column::Type.ne("registration_access_token")),
        )
        .await
        .map_err(AppError::internal)?;
    }
    Ok(())
}

/// Returns whether a row under `old_code` was found. When the new code already
/// has a row, relations are copied onto it and the old row is left to
/// [`retire_obsolete_built_in_scopes`].
async fn rename_built_in_scope(
    transaction: &DatabaseTransaction,
    graphql_resource_id: i64,
    old_code: &str,
    new_code: &str,
    management: Option<ManagementScope>,
) -> Result<bool, AppError> {
    // A management scope that already carries this code has its catalog identity.
    let current_identity =
        ManagementScope::from_name(old_code).map(|scope| built_in_permission_oid(scope).as_uuid());
    let Some(old) = ScopeEntity::find()
        .filter(ScopeColumn::BuiltIn.eq(true))
        .filter(ScopeColumn::ResourceId.eq(graphql_resource_id))
        .filter(ScopeColumn::Code.eq(old_code))
        .one(transaction)
        .await
        .map_err(AppError::internal)?
        .filter(|row| Some(row.oid) != current_identity)
    else {
        return Ok(false);
    };
    if let Some(new_id) = find_builtin_scope_id(transaction, new_code, graphql_resource_id).await? {
        let allow_client_granted = management.is_some_and(ManagementScope::m2m_allowed);
        copy_scope_relations(transaction, old.id, new_id, allow_client_granted).await?;
        return Ok(true);
    }
    let mut active: scope::ActiveModel = old.into();
    active.code = Set(new_code.to_owned());
    if let Some(scope) = management {
        active.oid = Set(built_in_permission_oid(scope).as_uuid());
    }
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(Timestamp::now().into()));
    active
        .update(transaction)
        .await
        .map_err(AppError::internal)?;
    Ok(true)
}

/// Retire built-in protocol, self-service and management scope rows that the
/// current catalog no longer defines. Every role that still references one loses
/// that permission with version rotation and audit; client assignments and
/// consents follow through their cascading foreign keys.
async fn retire_obsolete_built_in_scopes(
    transaction: &DatabaseTransaction,
    graphql_resource_id: i64,
) -> Result<(), AppError> {
    let (protocol, api): (Vec<_>, Vec<_>) =
        trusted_concrete_scope_codes().partition(|code| is_protocol_scope_code(code));
    let obsolete_ids = ScopeEntity::find()
        .select_only()
        .column(ScopeColumn::Id)
        .filter(ScopeColumn::BuiltIn.eq(true))
        .filter(
            Condition::any()
                .add(
                    Condition::all()
                        .add(ScopeColumn::ResourceId.is_null())
                        .add(ScopeColumn::Code.is_not_in(protocol)),
                )
                .add(
                    Condition::all()
                        .add(ScopeColumn::ResourceId.eq(graphql_resource_id))
                        .add(ScopeColumn::Code.is_not_in(api)),
                ),
        )
        .order_by_asc(ScopeColumn::Id)
        .into_tuple::<i64>()
        .all(transaction)
        .await
        .map_err(AppError::internal)?;
    if obsolete_ids.is_empty() {
        return Ok(());
    }

    authorization_lifecycle::lock_owner_lifecycle(transaction)
        .await
        .map_err(AppError::internal)?;
    retire_built_in_scopes(transaction, &obsolete_ids).await
}

/// Copy role, client and consent relations from `old_id` onto `new_id` before
/// `old_id` is retired. When `allow_client_granted` is `true`, existing
/// `client_granted` flags carry over (`true` wins over `false` on conflict);
/// when `false`, `client_granted` is forced to `false`.
async fn copy_scope_relations(
    transaction: &DatabaseTransaction,
    old_id: i64,
    new_id: i64,
    allow_client_granted: bool,
) -> Result<(), AppError> {
    let permissions = Query::select()
        .expr(Func::cust("gen_random_uuid"))
        .column(role_permission::Column::RoleId)
        .expr(Expr::value(new_id))
        .column(role_permission::Column::CreatedAt)
        .from(role_permission::Entity)
        .and_where(role_permission::Column::ScopeId.eq(old_id))
        .to_owned();
    let insert = Query::insert()
        .into_table(role_permission::Entity)
        .columns([
            role_permission::Column::Oid,
            role_permission::Column::RoleId,
            role_permission::Column::ScopeId,
            role_permission::Column::CreatedAt,
        ])
        .select_from(permissions)
        .map_err(AppError::internal)?
        .on_conflict(
            OnConflict::columns([
                role_permission::Column::RoleId,
                role_permission::Column::ScopeId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .to_owned();
    transaction
        .execute(&insert)
        .await
        .map_err(AppError::internal)?;

    let client_granted = client_scope::Column::ClientGranted;
    let (copied_grant, merged_grant) = if allow_client_granted {
        (
            Expr::col(client_granted),
            Expr::col((client_scope::Entity, client_granted))
                .or(Expr::col(("excluded", client_granted))),
        )
    } else {
        (Expr::value(false), Expr::value(false))
    };
    let assignments = Query::select()
        .column(client_scope::Column::ClientId)
        .expr(Expr::value(new_id))
        .expr(copied_grant)
        .column(client_scope::Column::CreatedAt)
        .from(client_scope::Entity)
        .and_where(client_scope::Column::ScopeId.eq(old_id))
        .to_owned();
    let insert = Query::insert()
        .into_table(client_scope::Entity)
        .columns([
            client_scope::Column::ClientId,
            client_scope::Column::ScopeId,
            client_granted,
            client_scope::Column::CreatedAt,
        ])
        .select_from(assignments)
        .map_err(AppError::internal)?
        .on_conflict(
            OnConflict::columns([
                client_scope::Column::ClientId,
                client_scope::Column::ScopeId,
            ])
            .value(client_granted, merged_grant)
            .to_owned(),
        )
        .to_owned();
    transaction
        .execute(&insert)
        .await
        .map_err(AppError::internal)?;

    let consents = Query::select()
        .column(user_client_consent::Column::UserId)
        .column(user_client_consent::Column::ClientId)
        .expr(Expr::value(new_id))
        .column(user_client_consent::Column::ApprovedAt)
        .from(user_client_consent::Entity)
        .and_where(user_client_consent::Column::ScopeId.eq(old_id))
        .to_owned();
    let insert = Query::insert()
        .into_table(user_client_consent::Entity)
        .columns([
            user_client_consent::Column::UserId,
            user_client_consent::Column::ClientId,
            user_client_consent::Column::ScopeId,
            user_client_consent::Column::ApprovedAt,
        ])
        .select_from(consents)
        .map_err(AppError::internal)?
        .on_conflict(
            OnConflict::columns([
                user_client_consent::Column::UserId,
                user_client_consent::Column::ClientId,
                user_client_consent::Column::ScopeId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .to_owned();
    transaction
        .execute(&insert)
        .await
        .map_err(AppError::internal)?;
    Ok(())
}

/// Remove retired built-in scope rows cleanly: reconcile affected roles
/// (version rotation, affected-user authority withdrawal, semantic audit),
/// withdraw authorizations and rotate versions for affected clients, and delete
/// the obsolete scope rows.
async fn retire_built_in_scopes(
    transaction: &DatabaseTransaction,
    obsolete_scope_ids: &[i64],
) -> Result<(), AppError> {
    if obsolete_scope_ids.is_empty() {
        return Ok(());
    }
    let obsolete = || obsolete_scope_ids.iter().copied();
    let (roles, clients) = scope_holders(transaction, obsolete_scope_ids).await?;

    role_permission::Entity::delete_many()
        .filter(role_permission::Column::ScopeId.is_in(obsolete()))
        .exec(transaction)
        .await
        .map_err(AppError::internal)?;
    for (role_id, role_oid) in roles {
        record_role_permission_change(transaction, role_id, role_oid).await?;
    }

    ScopeEntity::delete_many()
        .filter(ScopeColumn::BuiltIn.eq(true))
        .filter(ScopeColumn::Id.is_in(obsolete()))
        .exec(transaction)
        .await
        .map_err(AppError::internal)?;

    for (client_id, client_oid) in clients {
        record_client_change(
            transaction,
            client_id,
            client_oid,
            AuditAction::ClientScopeUpdate,
        )
        .await?;
    }

    Ok(())
}

fn reserved_scope_error(scope: String) -> AppError {
    authorization::error::ReservedManagementScope::new(scope).into()
}

fn built_in_identity_conflict() -> AppError {
    rbac::error::BuiltInIdentityConflict::new().into()
}

/// One built-in scope row as the seed expects it to be stored.
struct ScopeUpsert<'a> {
    resource_id: Option<i64>,
    /// Required stable `oid` when the scope has a canonical identity.
    canonical_oid: Option<Uuid>,
    code: &'a str,
    name: &'a str,
    name_zh_cn: &'a str,
    description: &'a str,
    description_zh_cn: &'a str,
}

async fn upsert_scope(db: &impl ConnectionTrait, row: ScopeUpsert<'_>) -> Result<(), AppError> {
    let ScopeUpsert {
        resource_id,
        canonical_oid,
        code,
        name,
        name_zh_cn,
        description,
        description_zh_cn,
    } = row;
    let names = json!({"en-US":name,"zh-CN":name_zh_cn});
    let descriptions = json!({"en-US":description,"zh-CN":description_zh_cn});
    let mut query = ScopeEntity::find().filter(ScopeColumn::Code.eq(code));
    query = match resource_id {
        Some(resource_id) => query.filter(ScopeColumn::ResourceId.eq(resource_id)),
        None => query.filter(ScopeColumn::ResourceId.is_null()),
    };
    let existing = query.one(db).await.map_err(AppError::internal)?;
    if let Some(existing) = existing {
        if !existing.built_in {
            return Err(reserved_scope_error(code.to_owned()));
        }
        if let Some(expected_oid) = canonical_oid
            && existing.oid != expected_oid
        {
            return Err(built_in_identity_conflict());
        }
        if existing.name == name
            && existing.names == names
            && existing.description == description
            && existing.descriptions == descriptions
            && existing.enabled
        {
            return Ok(());
        }
        let mut active: scope::ActiveModel = existing.into();
        active.name = Set(name.to_owned());
        active.names = Set(names);
        active.description = Set(description.to_owned());
        active.descriptions = Set(descriptions);
        active.enabled = Set(true);
        active.version = Set(Uuid::new_v4());
        active.updated_at = Set(Some(Timestamp::now().into()));
        active.update(db).await.map_err(AppError::internal)?;
        return Ok(());
    }
    scope::ActiveModel {
        oid: Set(canonical_oid.unwrap_or_else(Uuid::new_v4)),
        resource_id: Set(resource_id),
        code: Set(code.to_owned()),
        name: Set(name.to_owned()),
        names: Set(names),
        description: Set(description.to_owned()),
        descriptions: Set(descriptions),
        built_in: Set(true),
        enabled: Set(true),
        ..Default::default()
    }
    .insert(db)
    .await
    .map_err(AppError::internal)?;
    Ok(())
}
