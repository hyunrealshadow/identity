use async_graphql::{Context, ID, Object, Result};
use identity_application::{authorization::ManagementTarget, rbac::ResourcePageRequest};
use identity_domain::{authorization::ManagementScope, pagination::cursor_kind};

use super::types::{ResourceFilter, ResourceNode, ResourceOrder};
use crate::graphql::schema::{
    access::access,
    authorization::request_context,
    connection::{PageConnectionExt, PagedConnection, page_args},
    error::app_error,
    global_id::decode_resource_oid,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct ResourceQuery;

#[Object]
impl ResourceQuery {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ResourcesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ResourcesRead))
    )]
    async fn resource(&self, ctx: &Context<'_>, id: ID) -> Result<Option<ResourceNode>> {
        let oid = decode_resource_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .find_resource(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(record.map(ResourceNode::new))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ResourcesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ResourcesRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn resources(
        &self,
        ctx: &Context<'_>,
        filter: Option<ResourceFilter>,
        order_by: Option<ResourceOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<PagedConnection<cursor_kind::Resource, ResourceNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        let page = request
            .services()
            .rbac_management()
            .list_resources(ResourcePageRequest {
                filter: filter.unwrap_or_default().into_application(),
                order: order_by.unwrap_or_else(ResourceOrder::default_order).into(),
                page,
            })
            .await
            .map_err(|error| app_error(ctx, error))?;

        Ok(page.into_connection(ResourceNode::new))
    }
}
