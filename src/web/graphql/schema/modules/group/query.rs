use async_graphql::{Context, Guard, ID, Object, Result, connection::EmptyFields};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{
        GroupMembershipOrder as ApplicationMembershipOrder, GroupMembershipPageRequest,
        GroupOrder as ApplicationGroupOrder, GroupPageRequest,
        GroupRoleOrder as ApplicationRoleOrder, GroupRolePageRequest,
    },
};
use identity_domain::{
    authorization::{GroupOid, ManagementScope},
    pagination::{PageInput, cursor_kind},
};

use super::types::{
    GroupFilter, GroupMemberConnection, GroupMembershipFilter as GroupMembershipFilterInput,
    GroupMembershipOrder, GroupNode, GroupOrder, GroupRoleConnection,
    GroupRoleFilter as GroupRoleFilterInput, GroupRoleOrder,
};
use crate::graphql::schema::{
    RequestContext,
    access::access,
    authorization::request_context,
    connection::{PageConnectionExt, TotalConnection, page_args},
    error::app_error,
    global_id::decode_group_oid,
    management_guard::ManagementGuard,
    modules::{
        account::UserNode,
        relation::{RelationFacts, index_by},
        role::types::RoleNode,
    },
};

#[derive(Default)]
pub(crate) struct GroupQuery;

#[Object]
impl GroupQuery {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsRead))
    )]
    async fn group(&self, ctx: &Context<'_>, id: ID) -> Result<Option<GroupNode>> {
        let oid = decode_group_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .group_management()
            .find_group(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(record.map(GroupNode::new))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn groups(
        &self,
        ctx: &Context<'_>,
        filter: Option<GroupFilter>,
        order_by: Option<GroupOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<TotalConnection<cursor_kind::Group, GroupNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        load_group_connection(
            ctx,
            request,
            filter.unwrap_or_default(),
            order_by.unwrap_or_else(GroupOrder::default_order),
            page,
        )
        .await
    }
}

pub(crate) async fn load_group_connection(
    ctx: &Context<'_>,
    request: &RequestContext,
    filter: GroupFilter,
    order: GroupOrder,
    page: PageInput,
) -> Result<TotalConnection<cursor_kind::Group, GroupNode>> {
    ensure_relationship_read_guards(ctx, &filter).await?;
    let filter = filter.into_application(ctx)?;
    let page = request
        .services()
        .group_management()
        .list_groups(GroupPageRequest {
            filter: filter.clone(),
            order: ApplicationGroupOrder::from(order),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    page.into_total_connection(
        ctx,
        request.services().group_management().count_groups(filter),
        GroupNode::new,
    )
    .await
}

/// A group list filter that reveals membership or role-assignment relations needs
/// the corresponding relationship-read authority in addition to `management.group.read`.
/// This also covers root compositions such as `User.groups(filter: {roleId})`
/// and `Role.groups(filter: {userId})`.
async fn ensure_relationship_read_guards(ctx: &Context<'_>, filter: &GroupFilter) -> Result<()> {
    if filter.user_id.is_some() {
        ManagementGuard::new(
            ManagementScope::GroupMembersRead,
            ManagementTarget::instance(),
        )
        .check(ctx)
        .await?;
    }
    if filter.role_id.is_some() {
        ManagementGuard::new(
            ManagementScope::RoleAssignmentsRead,
            ManagementTarget::instance(),
        )
        .check(ctx)
        .await?;
    }
    Ok(())
}

pub(crate) async fn load_group_members(
    ctx: &Context<'_>,
    request: &RequestContext,
    group_oid: GroupOid,
    filter: GroupMembershipFilterInput,
    order: GroupMembershipOrder,
    page: PageInput,
) -> Result<GroupMemberConnection> {
    let filter = filter.into_application(ctx)?;
    let page = request
        .services()
        .group_management()
        .list_group_memberships(
            group_oid,
            GroupMembershipPageRequest {
                filter,
                order: ApplicationMembershipOrder::from(order),
                page,
            },
        )
        .await
        .map_err(|error| app_error(ctx, error))?;
    let users = request
        .services()
        .user_management()
        .find_users(page.items.iter().map(|edge| edge.item.user_oid).collect())
        .await
        .map_err(|error| app_error(ctx, error))?;
    let mut users = index_by(users, |user| user.oid);
    Ok(page.into_edge_connection(EmptyFields, |record| {
        let user = users.remove(&record.user_oid)?;
        Some((
            UserNode::managed(user),
            RelationFacts {
                granted_by_user_oid: record.granted_by_user_oid,
                reason: record.reason,
                enabled: record.enabled,
                revoked_at: record.revoked_at,
                created_at: record.created_at,
                updated_at: record.updated_at,
            },
        ))
    }))
}

pub(crate) async fn load_group_roles(
    ctx: &Context<'_>,
    request: &RequestContext,
    group_oid: GroupOid,
    filter: GroupRoleFilterInput,
    order: GroupRoleOrder,
    page: PageInput,
) -> Result<GroupRoleConnection> {
    let filter = filter.into_application(ctx)?;
    let page = request
        .services()
        .group_management()
        .list_group_roles(
            group_oid,
            GroupRolePageRequest {
                filter,
                order: ApplicationRoleOrder::from(order),
                page,
            },
        )
        .await
        .map_err(|error| app_error(ctx, error))?;
    let roles = request
        .services()
        .rbac_management()
        .find_roles(page.items.iter().map(|edge| edge.item.role_oid).collect())
        .await
        .map_err(|error| app_error(ctx, error))?;
    let mut roles = index_by(roles, |role| role.oid.as_uuid());
    Ok(page.into_edge_connection(EmptyFields, |record| {
        let role = roles.remove(&record.role_oid.as_uuid())?;
        Some((
            RoleNode::new(role),
            RelationFacts {
                granted_by_user_oid: record.granted_by_user_oid,
                reason: record.reason,
                enabled: record.enabled,
                revoked_at: record.revoked_at,
                created_at: record.created_at,
                updated_at: record.updated_at,
            },
        ))
    }))
}
