//! Self-service group, role, and effective-permission projections for the
//! authenticated account (`user.read` only).

use std::collections::{BTreeSet, HashMap};

use async_graphql::{Context, ID, Object, Result, connection::CursorType};
use chrono::{DateTime, Utc};
use identity_application::{
    error::AppError,
    rbac::{
        AccountGroupPageRequest, AccountPermissionPageRequest, AccountPermissionRecord,
        AccountRoleGrant, AccountRolePageRequest, GroupRecord, RoleRecord, ScopeOid,
    },
};
use identity_domain::{
    pagination::{PageInput, cursor_kind},
    rbac::{GroupOid, ResourceOid, RoleOid},
};

use super::super::{
    group::{
        integration as group_integration,
        types::{GroupOrder, LocalizedTextNode, group_global_id},
    },
    relation::index_by,
    resource::{
        support::decode_oid,
        types::{ResourceGlobalId, resource_global_id},
    },
    role::{
        integration as role_integration,
        types::role_global_id,
        user_role::{AuthorizationSource, EffectivePermissionOrder, UserRoleOrder},
    },
    scope::types::scope_global_id,
};
use crate::graphql::schema::{
    RequestContext,
    connection::{self, ConnectionTotal, OpaqueCursor, define_connection},
    error::app_error,
};

const BATCH_LOOKUP_CHUNK: usize = 100;

#[derive(Clone)]
pub(crate) struct AccountGroupNode {
    id: ID,
    record: GroupRecord,
}

impl From<GroupRecord> for AccountGroupNode {
    fn from(record: GroupRecord) -> Self {
        Self {
            id: group_global_id(record.oid),
            record,
        }
    }
}

#[Object(name = "AccountGroup")]
impl AccountGroupNode {
    #[graphql(complexity = 0)]
    async fn id(&self) -> &ID {
        &self.id
    }

    #[graphql(complexity = 0)]
    async fn name(&self) -> &str {
        &self.record.name
    }

    #[graphql(complexity = 0)]
    async fn description(&self) -> &str {
        &self.record.description
    }

    #[graphql(complexity = 0)]
    async fn names(&self) -> Vec<LocalizedTextNode> {
        self.record
            .names
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn descriptions(&self) -> Vec<LocalizedTextNode> {
        self.record
            .descriptions
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn built_in(&self) -> bool {
        self.record.built_in
    }
}

pub(crate) struct AccountGroupEdge {
    cursor: OpaqueCursor<cursor_kind::AccountGroup>,
    joined_at: DateTime<Utc>,
    node: AccountGroupNode,
}

#[Object]
impl AccountGroupEdge {
    #[graphql(complexity = 0)]
    async fn cursor(&self) -> String {
        self.cursor.encode_cursor()
    }

    #[graphql(complexity = 0)]
    async fn joined_at(&self) -> DateTime<Utc> {
        self.joined_at
    }

    #[graphql(complexity = "child_complexity")]
    async fn node(&self) -> &AccountGroupNode {
        &self.node
    }
}

define_connection!(flat pub(crate) struct AccountGroupConnection, AccountGroupEdge, AccountGroupNode);

#[derive(Clone)]
pub(crate) struct AccountRoleNode {
    id: ID,
    record: RoleRecord,
}

impl From<RoleRecord> for AccountRoleNode {
    fn from(record: RoleRecord) -> Self {
        Self {
            id: role_global_id(record.oid),
            record,
        }
    }
}

#[Object(name = "AccountRole")]
impl AccountRoleNode {
    #[graphql(complexity = 0)]
    async fn id(&self) -> &ID {
        &self.id
    }

    #[graphql(complexity = 0)]
    async fn name(&self) -> &str {
        &self.record.name
    }

    #[graphql(complexity = 0)]
    async fn description(&self) -> &str {
        &self.record.description
    }

    #[graphql(complexity = 0)]
    async fn names(&self) -> Vec<LocalizedTextNode> {
        self.record
            .names
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn descriptions(&self) -> Vec<LocalizedTextNode> {
        self.record
            .descriptions
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn built_in(&self) -> bool {
        self.record.built_in
    }
}

pub(crate) struct AccountRoleEdge {
    cursor: OpaqueCursor<cursor_kind::AccountRole>,
    source: AuthorizationSource,
    granted_at: DateTime<Utc>,
    group_id: Option<ID>,
    group: Option<AccountGroupNode>,
    node: AccountRoleNode,
}

#[Object]
impl AccountRoleEdge {
    #[graphql(complexity = 0)]
    async fn cursor(&self) -> String {
        self.cursor.encode_cursor()
    }

    #[graphql(complexity = 0)]
    async fn source(&self) -> AuthorizationSource {
        self.source
    }

    #[graphql(complexity = 0)]
    async fn granted_at(&self) -> DateTime<Utc> {
        self.granted_at
    }

    #[graphql(complexity = 0)]
    async fn group_id(&self) -> Option<&ID> {
        self.group_id.as_ref()
    }

    #[graphql(complexity = "child_complexity")]
    async fn group(&self) -> Option<&AccountGroupNode> {
        self.group.as_ref()
    }

    #[graphql(complexity = "child_complexity")]
    async fn node(&self) -> &AccountRoleNode {
        &self.node
    }
}

define_connection!(flat pub(crate) struct AccountRoleConnection, AccountRoleEdge, AccountRoleNode);

pub(crate) struct AccountPermissionRoleSource {
    role_id: ID,
    role: AccountRoleNode,
}

#[Object]
impl AccountPermissionRoleSource {
    #[graphql(complexity = 0)]
    async fn role_id(&self) -> &ID {
        &self.role_id
    }

    #[graphql(complexity = "child_complexity")]
    async fn role(&self) -> &AccountRoleNode {
        &self.role
    }
}

pub(crate) struct AccountPermissionGroupSource {
    group_id: ID,
    role_id: ID,
    group: AccountGroupNode,
    role: AccountRoleNode,
}

#[Object]
impl AccountPermissionGroupSource {
    #[graphql(complexity = 0)]
    async fn group_id(&self) -> &ID {
        &self.group_id
    }

    #[graphql(complexity = 0)]
    async fn role_id(&self) -> &ID {
        &self.role_id
    }

    #[graphql(complexity = "child_complexity")]
    async fn group(&self) -> &AccountGroupNode {
        &self.group
    }

    #[graphql(complexity = "child_complexity")]
    async fn role(&self) -> &AccountRoleNode {
        &self.role
    }
}

pub(crate) struct AccountPermissionNode {
    permission_id: ID,
    resource_id: ID,
    record: AccountPermissionRecord,
    sources: Vec<AccountPermissionRoleSource>,
    group_sources: Vec<AccountPermissionGroupSource>,
}

#[Object(name = "AccountPermission")]
impl AccountPermissionNode {
    #[graphql(complexity = 0)]
    async fn permission_id(&self) -> &ID {
        &self.permission_id
    }

    #[graphql(complexity = 0)]
    async fn resource_id(&self) -> &ID {
        &self.resource_id
    }

    #[graphql(complexity = 0)]
    async fn resource_uri(&self) -> &str {
        &self.record.resource_uri
    }

    #[graphql(complexity = 0)]
    async fn resource_name(&self) -> &str {
        &self.record.resource_name
    }

    #[graphql(complexity = 0)]
    async fn code(&self) -> &str {
        &self.record.code
    }

    #[graphql(complexity = 0)]
    async fn scope(&self) -> &str {
        &self.record.scope
    }

    #[graphql(complexity = 0)]
    async fn name(&self) -> &str {
        &self.record.name
    }

    #[graphql(complexity = 0)]
    async fn names(&self) -> Vec<LocalizedTextNode> {
        self.record
            .names
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn description(&self) -> &str {
        &self.record.description
    }

    #[graphql(complexity = 0)]
    async fn descriptions(&self) -> Vec<LocalizedTextNode> {
        self.record
            .descriptions
            .iter()
            .cloned()
            .map(LocalizedTextNode::from)
            .collect()
    }

    #[graphql(complexity = 0)]
    async fn built_in(&self) -> bool {
        self.record.built_in
    }

    #[graphql(complexity = "child_complexity")]
    async fn sources(&self) -> &[AccountPermissionRoleSource] {
        &self.sources
    }

    #[graphql(complexity = "child_complexity")]
    async fn group_sources(&self) -> &[AccountPermissionGroupSource] {
        &self.group_sources
    }
}

define_connection!(
    simple_edge pub(crate) struct AccountPermissionEdge,
    cursor_kind::AccountPermission,
    AccountPermissionNode
);

define_connection!(
    flat pub(crate) struct AccountPermissionConnection,
    AccountPermissionEdge,
    AccountPermissionNode
);

async fn batch_find_roles(
    request: &RequestContext,
    oids: impl IntoIterator<Item = RoleOid>,
) -> std::result::Result<HashMap<RoleOid, RoleRecord>, AppError> {
    let unique = oids.into_iter().collect::<BTreeSet<_>>();
    if unique.is_empty() {
        return Ok(HashMap::new());
    }
    let unique = unique.into_iter().collect::<Vec<_>>();
    let mut all = Vec::with_capacity(unique.len());
    for chunk in unique.chunks(BATCH_LOOKUP_CHUNK) {
        let found = role_integration::find_roles(request, chunk.to_vec()).await?;
        all.extend(found);
    }
    Ok(index_by(all, |role| role.oid))
}

async fn batch_find_groups(
    request: &RequestContext,
    oids: impl IntoIterator<Item = GroupOid>,
) -> std::result::Result<HashMap<GroupOid, GroupRecord>, AppError> {
    let unique = oids.into_iter().collect::<BTreeSet<_>>();
    if unique.is_empty() {
        return Ok(HashMap::new());
    }
    let unique = unique.into_iter().collect::<Vec<_>>();
    let mut all = Vec::with_capacity(unique.len());
    for chunk in unique.chunks(BATCH_LOOKUP_CHUNK) {
        let found = group_integration::find_groups(request, chunk.to_vec()).await?;
        all.extend(found);
    }
    Ok(index_by(all, |group| group.oid))
}

pub(crate) async fn load_account_groups(
    ctx: &Context<'_>,
    request: &RequestContext,
    order: GroupOrder,
    page: PageInput,
) -> Result<AccountGroupConnection> {
    let user_oid = request.user_oid()?;
    let page_result = request
        .state
        .services()
        .group_management()
        .list_account_groups(AccountGroupPageRequest {
            user_oid,
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    let total: ConnectionTotal = connection::connection_total(ctx, async {
        request
            .state
            .services()
            .group_management()
            .count_account_groups(user_oid)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;

    Ok(AccountGroupConnection::from_page_edges(
        page_result,
        total.total_count,
        |cursor, item| {
            Some(AccountGroupEdge {
                cursor,
                joined_at: item.joined_at,
                node: AccountGroupNode::from(item.group),
            })
        },
    ))
}

pub(crate) async fn load_account_roles(
    ctx: &Context<'_>,
    request: &RequestContext,
    source: Option<AuthorizationSource>,
    order: UserRoleOrder,
    page: PageInput,
) -> Result<AccountRoleConnection> {
    let user_oid = request.user_oid()?;
    let app_source = source.map(Into::into);
    let page_result = request
        .state
        .services()
        .rbac_management()
        .list_account_roles(AccountRolePageRequest {
            user_oid,
            source: app_source,
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    let total = connection::connection_total(ctx, async {
        request
            .state
            .services()
            .rbac_management()
            .count_account_roles(user_oid, app_source)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;

    let role_oids = page_result
        .items
        .iter()
        .map(|edge| edge.item.role_oid())
        .collect::<Vec<_>>();
    let group_oids = page_result
        .items
        .iter()
        .filter_map(|edge| edge.item.group_oid())
        .collect::<Vec<_>>();
    let roles = batch_find_roles(request, role_oids)
        .await
        .map_err(|error| app_error(ctx, error))?;
    let groups = batch_find_groups(request, group_oids)
        .await
        .map_err(|error| app_error(ctx, error))?;

    Ok(AccountRoleConnection::from_page_edges(
        page_result,
        total.total_count,
        |cursor, item| {
            let role = roles.get(&item.role_oid())?;
            let (edge_source, group_id, group, granted_at) = match item {
                AccountRoleGrant::Direct { granted_at, .. } => {
                    (AuthorizationSource::Direct, None, None, granted_at)
                }
                AccountRoleGrant::Group {
                    group_oid,
                    granted_at,
                    ..
                } => {
                    let group = groups.get(&group_oid)?;
                    (
                        AuthorizationSource::Group,
                        Some(group_global_id(group_oid)),
                        Some(AccountGroupNode::from(group.clone())),
                        granted_at,
                    )
                }
            };
            Some(AccountRoleEdge {
                cursor,
                source: edge_source,
                granted_at,
                group_id,
                group,
                node: AccountRoleNode::from(role.clone()),
            })
        },
    ))
}

pub(crate) async fn load_account_permissions(
    ctx: &Context<'_>,
    request: &RequestContext,
    resource_id: Option<ID>,
    source: Option<AuthorizationSource>,
    order: EffectivePermissionOrder,
    page: PageInput,
) -> Result<AccountPermissionConnection> {
    let user_oid = request.user_oid()?;
    let resource_oid = resource_id
        .as_ref()
        .map(|id| decode_oid::<ResourceGlobalId>(ctx, id).map(ResourceOid))
        .transpose()?;
    let app_source = source.map(Into::into);
    let page_result = request
        .state
        .services()
        .rbac_management()
        .list_account_permissions(AccountPermissionPageRequest {
            user_oid,
            resource_oid,
            source: app_source,
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    let total = connection::connection_total(ctx, async {
        request
            .state
            .services()
            .rbac_management()
            .count_account_permissions(user_oid, resource_oid, app_source)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;

    let role_oids = page_result
        .items
        .iter()
        .flat_map(|edge| {
            edge.item
                .sources
                .iter()
                .map(|source| source.role_oid)
                .chain(edge.item.group_sources.iter().map(|source| source.role_oid))
        })
        .collect::<Vec<_>>();
    let group_oids = page_result
        .items
        .iter()
        .flat_map(|edge| {
            edge.item
                .group_sources
                .iter()
                .map(|source| source.group_oid)
        })
        .collect::<Vec<_>>();
    let roles = batch_find_roles(request, role_oids)
        .await
        .map_err(|error| app_error(ctx, error))?;
    let groups = batch_find_groups(request, group_oids)
        .await
        .map_err(|error| app_error(ctx, error))?;

    Ok(AccountPermissionConnection::from_page(
        page_result,
        total.total_count,
        |record| {
            let sources = record
                .sources
                .iter()
                .filter_map(|source| {
                    let role = roles.get(&source.role_oid)?;
                    Some(AccountPermissionRoleSource {
                        role_id: role_global_id(source.role_oid),
                        role: AccountRoleNode::from(role.clone()),
                    })
                })
                .collect();
            let group_sources = record
                .group_sources
                .iter()
                .filter_map(|source| {
                    let group = groups.get(&source.group_oid)?;
                    let role = roles.get(&source.role_oid)?;
                    Some(AccountPermissionGroupSource {
                        group_id: group_global_id(source.group_oid),
                        role_id: role_global_id(source.role_oid),
                        group: AccountGroupNode::from(group.clone()),
                        role: AccountRoleNode::from(role.clone()),
                    })
                })
                .collect();
            AccountPermissionNode {
                permission_id: scope_global_id(ScopeOid(record.permission_oid.0)),
                resource_id: resource_global_id(record.resource_oid),
                record,
                sources,
                group_sources,
            }
        },
    ))
}
