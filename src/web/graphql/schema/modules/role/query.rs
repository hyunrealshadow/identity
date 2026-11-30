use async_graphql::{Context, ID, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{EffectivePermissionPageRequest, RolePageRequest},
};
use identity_domain::{
    authorization::ManagementScope,
    pagination::{PageInput, cursor_kind},
    rbac::ResourceOid,
    user::UserOid,
};

use super::{
    connection::EffectivePermissionConnection,
    types::{RoleFilter, RoleNode, RoleOrder},
    user_role::{
        AuthorizationSource, EffectivePermissionNode, EffectivePermissionOrder,
        ensure_group_source_read,
    },
};
use crate::graphql::schema::{
    RequestContext,
    access::access,
    authorization::request_context,
    connection::{self, PageConnectionExt, TotalConnection, page_args},
    error::app_error,
    global_id::decode_role_oid,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct RoleQuery;

#[Object]
impl RoleQuery {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesRead))
    )]
    async fn role(&self, ctx: &Context<'_>, id: ID) -> Result<Option<RoleNode>> {
        let oid = decode_role_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .find_role(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(record.map(RoleNode::new))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn roles(
        &self,
        ctx: &Context<'_>,
        filter: Option<RoleFilter>,
        order_by: Option<RoleOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<TotalConnection<cursor_kind::Role, RoleNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        load_role_connection(
            ctx,
            request,
            filter.unwrap_or_default(),
            order_by.unwrap_or_else(RoleOrder::default_order),
            page,
        )
        .await
    }
}

pub(crate) async fn load_role_connection(
    ctx: &Context<'_>,
    request: &RequestContext,
    filter: RoleFilter,
    order: RoleOrder,
    page: PageInput,
) -> Result<TotalConnection<cursor_kind::Role, RoleNode>> {
    let filter = filter.into_application(ctx)?;
    let page = request
        .services()
        .rbac_management()
        .list_roles(RolePageRequest {
            filter: filter.clone(),
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    page.into_total_connection(
        ctx,
        request.services().rbac_management().count_roles(filter),
        RoleNode::new,
    )
    .await
}

pub(crate) async fn load_effective_permission_connection(
    ctx: &Context<'_>,
    request: &RequestContext,
    user_oid: UserOid,
    resource_oid: ResourceOid,
    source: Option<AuthorizationSource>,
    order: EffectivePermissionOrder,
    page: PageInput,
) -> Result<EffectivePermissionConnection> {
    if source.is_some() {
        // Either filter value is derived from group memberships and roles.
        ensure_group_source_read(ctx).await?;
    }
    let source = source.map(Into::into);
    let page = request
        .services()
        .rbac_management()
        .list_user_permissions(EffectivePermissionPageRequest {
            user_oid,
            resource_oid,
            source,
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    let total = connection::connection_total(ctx, async {
        request
            .services()
            .rbac_management()
            .count_user_permissions(user_oid, resource_oid, source)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;
    Ok(EffectivePermissionConnection::from_page(
        page.page,
        page.user_version,
        total.total_count,
        EffectivePermissionNode::new,
    ))
}
