use async_graphql::{Context, ID, Object, Result};
use identity_application::{authorization::ManagementTarget, user::management::UserPageRequest};
use identity_domain::{authorization::ManagementScope, pagination::cursor_kind};

use super::types::{UserFilter, UserOrder};
use crate::graphql::schema::{
    access::access,
    authorization::request_context,
    connection::{PageConnectionExt, TotalConnection, page_args},
    error::app_error,
    global_id::decode_user_oid,
    management_guard::ManagementGuard,
    modules::account::UserNode,
};

#[derive(Default)]
pub(crate) struct UserManagementQuery;

#[Object]
impl UserManagementQuery {
    /// Whether new users can be invited to set their own password: email
    /// delivery and the sign-in address are configured.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn user_invitations_available(&self, ctx: &Context<'_>) -> Result<bool> {
        let request = request_context(ctx)?;
        Ok(request.services().user_management().invitations_available())
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead))
    )]
    async fn user(&self, ctx: &Context<'_>, id: ID) -> Result<Option<UserNode>> {
        let oid = decode_user_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .user_management()
            .find_user(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(record.map(UserNode::managed))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn users(
        &self,
        ctx: &Context<'_>,
        filter: Option<UserFilter>,
        order_by: Option<UserOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<TotalConnection<cursor_kind::User, UserNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        let filter = filter.unwrap_or_default();
        let page = request
            .services()
            .user_management()
            .list_users(UserPageRequest {
                filter: filter.clone().into(),
                order: order_by.unwrap_or_else(UserOrder::default_order).into(),
                page,
            })
            .await
            .map_err(|error| app_error(ctx, error))?;

        page.into_total_connection(
            ctx,
            request
                .services()
                .user_management()
                .count_users(filter.into()),
            UserNode::managed,
        )
        .await
    }
}
