use async_graphql::{Context, Object, Result};
use identity_domain::{
    authentication::SessionOid,
    openid_connect::ApiScope,
    pagination::{MAX_PAGE_SIZE, cursor_kind},
};
use uuid::Uuid;

use super::types::SessionNode;
use crate::graphql::schema::{
    access::access,
    authorization::{ScopeGuard, UserPrincipalGuard, request_context},
    connection::{PageConnectionExt, PagedConnection, validate_page_with_max},
    error::app_error,
};

#[derive(Default)]
pub(crate) struct SessionQuery;

#[Object]
impl SessionQuery {
    #[graphql(
        guard = "UserPrincipalGuard.and(ScopeGuard::new(ApiScope::SessionRead))",
        directive = access::apply(ScopeGuard::policy(ApiScope::SessionRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    async fn sessions(
        &self,
        ctx: &Context<'_>,
        after: Option<String>,
        before: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
    ) -> Result<PagedConnection<cursor_kind::Session, SessionNode>> {
        let request = request_context(ctx)?;
        let current_session_oid = request.claims.session_oid;
        let user_oid = Uuid::from(request.user_oid()?);
        session_connection(
            ctx,
            user_oid,
            current_session_oid,
            after,
            before,
            first,
            last,
        )
        .await
    }
}

/// One page of `user_oid`'s active sessions, newest activity first.
/// `current_session_oid` marks the session behind the request, if any.
pub(crate) async fn session_connection(
    ctx: &Context<'_>,
    user_oid: Uuid,
    current_session_oid: Option<SessionOid>,
    after: Option<String>,
    before: Option<String>,
    first: Option<i32>,
    last: Option<i32>,
) -> Result<PagedConnection<cursor_kind::Session, SessionNode>> {
    let request = request_context(ctx)?;
    let max_page_size = ctx.data_opt::<usize>().copied().unwrap_or(MAX_PAGE_SIZE);
    let validated = validate_page_with_max(
        ctx,
        first,
        after.as_deref(),
        last,
        before.as_deref(),
        max_page_size,
    )?;

    let page = request
        .services()
        .session()
        .list_active_sessions_connection(
            identity_domain::user::UserOid::from_uuid(user_oid),
            validated,
        )
        .await
        .map_err(|error| app_error(ctx, error))?;

    Ok(page.into_connection(|session| SessionNode::new(session, current_session_oid)))
}
