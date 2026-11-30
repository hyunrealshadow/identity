use async_graphql::{Context, ID, Object, Result};
use identity_application::{authorization::ManagementTarget, rbac::ScopePageRequest};
use identity_domain::{authorization::ManagementScope, pagination::PageInput};

use super::{
    connection::ScopeConnection,
    types::{ScopeFilter, ScopeNode, ScopeOrder},
};
use crate::graphql::schema::{
    RequestContext,
    access::access,
    authorization::request_context,
    connection::{self, page_args},
    error::app_error,
    global_id::decode_scope_oid,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct ScopeQuery;

#[Object]
impl ScopeQuery {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesRead))
    )]
    async fn scope(&self, ctx: &Context<'_>, id: ID) -> Result<Option<ScopeNode>> {
        let oid = decode_scope_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .find_scope(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(record.map(ScopeNode::new))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesRead)),
        complexity = "crate::graphql::schema::connection::nested_page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn scopes(
        &self,
        ctx: &Context<'_>,
        filter: Option<ScopeFilter>,
        order_by: Option<ScopeOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<ScopeConnection> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        load_scope_connection(
            ctx,
            request,
            filter.unwrap_or_default(),
            order_by.unwrap_or_else(ScopeOrder::default_order),
            page,
        )
        .await
    }
}

pub(crate) async fn load_scope_connection(
    ctx: &Context<'_>,
    request: &RequestContext,
    filter: ScopeFilter,
    order: ScopeOrder,
    page: PageInput,
) -> Result<ScopeConnection> {
    let filter = filter.into_application(ctx)?;
    let page = request
        .services()
        .rbac_management()
        .list_scopes(ScopePageRequest {
            filter: filter.clone(),
            order: order.into(),
            page,
        })
        .await
        .map_err(|error| app_error(ctx, error))?;
    let additional = connection::connection_total(ctx, async {
        request
            .services()
            .rbac_management()
            .count_scopes(filter)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;
    Ok(ScopeConnection::from_page(
        page,
        additional.total_count,
        ScopeNode::new,
    ))
}
