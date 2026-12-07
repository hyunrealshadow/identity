use crate::graphql::schema::scalar::DateTime;
use std::sync::Arc;

use async_graphql::{Context, Object, Result, SimpleObject};
use identity_domain::authentication::{AuthenticationContextClass, authentication_is_fresh};
use jiff::Timestamp;

use crate::graphql::schema::{
    access::{AccessPolicy, access},
    authorization::{EffectivePermissionsProvider, EffectivePermissionsView, request_context},
    error::app_error,
};

#[derive(Default)]
pub(crate) struct AuthorizationQuery;

#[Object]
impl AuthorizationQuery {
    /// Effective permissions for the current principal. This field only needs
    /// a valid principal: it never requires a management scope, never accepts a
    /// target user and never grants a scope by itself.
    #[graphql(directive = access::apply(AccessPolicy::authenticated()))]
    async fn effective_permissions(&self, ctx: &Context<'_>) -> Result<EffectivePermissions> {
        let request = request_context(ctx)?;
        let view = match ctx.data_opt::<Arc<dyn EffectivePermissionsProvider>>() {
            Some(provider) => provider
                .effective_permissions(request)
                .await
                .map_err(|error| app_error(ctx, error))?,
            None => EffectivePermissionsView {
                requestable_scopes: Vec::new(),
                effective_scopes: Vec::new(),
            },
        };

        let granted_scopes = request
            .claims
            .scope
            .management_scopes()
            .into_iter()
            .map(|scope| scope.name().to_owned())
            .collect();
        let now = Timestamp::now().as_second();
        let aal2 = request
            .claims
            .acr
            .is_some_and(|acr| acr.satisfies(AuthenticationContextClass::MultiFactor));
        let recent_ttl = request
            .services()
            .session_settings()
            .current()
            .recent_authentication_lifetime()
            .as_secs();
        let recent = aal2
            && request
                .claims
                .auth_time
                .is_some_and(|auth_time| authentication_is_fresh(auth_time, now, recent_ttl));
        let auth_time = request
            .claims
            .auth_time
            .and_then(|auth_time| jiff::Timestamp::from_second(auth_time).ok().map(Into::into));

        Ok(EffectivePermissions {
            requestable_scopes: view.requestable_scopes,
            granted_scopes,
            effective_scopes: view.effective_scopes,
            authentication: AuthenticationContext {
                acr: request.claims.acr.map(|acr| acr.to_string()),
                auth_time,
                aal2,
                recent,
            },
        })
    }
}

#[derive(SimpleObject)]
pub(crate) struct EffectivePermissions {
    requestable_scopes: Vec<String>,
    granted_scopes: Vec<String>,
    effective_scopes: Vec<String>,
    authentication: AuthenticationContext,
}

#[derive(SimpleObject)]
pub(crate) struct AuthenticationContext {
    acr: Option<String>,
    auth_time: Option<DateTime>,
    aal2: bool,
    recent: bool,
}
