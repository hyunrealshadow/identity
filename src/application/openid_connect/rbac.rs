//! Business RBAC issuance policy and the live scope of a credential.
//!
//! The helpers here never infer authority from a scope name, role key or
//! audience. A credential's scope only narrows what its client and user may do
//! now; it records no authority of its own.

use std::{collections::BTreeSet, sync::Arc};

use identity_domain::{
    authorization::{ManagementAuthorityRepository, catalog::is_management_scope_name},
    client_authorization::AccessTokenPrincipal,
    openid_connect::{API_RESOURCE, OpenIdConnectClient, ScopeSet},
    rbac::{
        ACCOUNT_SELF_SERVICE_SCOPES, RbacAuthorizationError, RbacAuthorizationRepository,
        STANDARD_OIDC_SCOPES, effective_scope_names,
    },
    user::UserOid,
};

use crate::{
    application::openid_connect::provider::OpenIdProviderService,
    error::{
        AppError,
        codes::{authorization, openid_connect},
        kind::ErrorKind,
    },
};

/// Business scopes name a permission of an API resource: neither protocol
/// controls, account/session self-service nor management scopes.
fn is_business_scope_name(name: &str) -> bool {
    !STANDARD_OIDC_SCOPES.contains(&name)
        && !ACCOUNT_SELF_SERVICE_SCOPES.contains(&name)
        && !is_management_scope_name(name)
}

/// Scope names that are neither protocol controls nor account/session
/// self-service scopes. Management names are rejected by callers before this
/// helper is used.
#[must_use]
pub(crate) fn business_scope_names(scope: &ScopeSet) -> BTreeSet<String> {
    scope
        .names()
        .into_iter()
        .filter(|name| is_business_scope_name(name))
        .map(|name| (*name).to_owned())
        .collect()
}

/// Rebuild a scope string retaining protocol controls and exactly the supplied
/// business scopes. Any self-service or management name is intentionally
/// dropped; callers must have rejected those combinations already.
#[must_use]
pub(crate) fn clip_scope(requested: &ScopeSet, business_scopes: &BTreeSet<String>) -> String {
    let mut names = requested
        .names()
        .into_iter()
        .filter(|name| STANDARD_OIDC_SCOPES.contains(name))
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    names.extend(business_scopes.iter().cloned());
    names.join(" ")
}

pub(crate) struct LiveScopePorts<'a> {
    pub management: Option<&'a Arc<dyn ManagementAuthorityRepository>>,
    pub rbac: Option<&'a Arc<dyn RbacAuthorizationRepository>>,
    pub provider: &'a Arc<OpenIdProviderService>,
}

/// Who a credential acts for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ScopeSubject {
    User(UserOid),
    Client,
}

/// Maps a refusal of the live scope with `denied`, keeping a failure to evaluate
/// it a server error: the credential may still be good.
pub(crate) fn scope_denial(
    denied: impl FnOnce(AppError) -> AppError,
) -> impl FnOnce(AppError) -> AppError {
    |error| {
        if error.kind() == ErrorKind::Internal {
            error
        } else {
            denied(error)
        }
    }
}

/// The part of a granted scope that is usable now: the granted scope, within
/// the client's current ceiling for the target resources, within the user's
/// current permissions. Removed permissions drop out and restored ones return;
/// nothing outside the granted scope is ever added.
///
/// Without a target resource, protocol-only grants are checked against the
/// client's current protocol scopes, and first-party API/management grants
/// target [`API_RESOURCE`].
pub(crate) async fn current_scope(
    ports: &LiveScopePorts<'_>,
    client: &OpenIdConnectClient,
    subject: ScopeSubject,
    resources: &[String],
    granted: &ScopeSet,
) -> Result<ScopeSet, AppError> {
    let invalid = || openid_connect::error::InvalidToken.into_error();
    if resources.is_empty() {
        if granted.has_api_scopes() || granted.has_management_scopes() {
            return Box::pin(current_scope(
                ports,
                client,
                subject,
                &[API_RESOURCE.to_owned()],
                granted,
            ))
            .await;
        }
        let ceiling = ports.provider.client_protocol_scopes(client).await?;
        let kept = granted
            .names()
            .into_iter()
            .filter(|name| STANDARD_OIDC_SCOPES.contains(name) && ceiling.contains(*name))
            .collect::<Vec<_>>()
            .join(" ");
        return ScopeSet::parse(&kept).map_err(openid_connect::error::InvalidToken::map_source());
    }
    let principal = match subject {
        ScopeSubject::User(_) => AccessTokenPrincipal::User,
        ScopeSubject::Client => AccessTokenPrincipal::Client,
    };
    let names = granted.names();
    let mut usable = BTreeSet::new();
    for resource in resources {
        let mut ceiling = ports
            .provider
            .client_scopes_for_resource(client, resource, principal)
            .await?;
        ceiling.retain(|name| names.contains(&name.as_str()));
        if let ScopeSubject::User(user) = subject
            && resource != API_RESOURCE
            && ceiling.iter().any(|name| is_business_scope_name(name))
        {
            let state = ports
                .rbac
                .ok_or_else(invalid)?
                .authorization_state(user, resource)
                .await
                .map_err(|error| match error {
                    RbacAuthorizationError::ResourceNotFound
                    | RbacAuthorizationError::UserNotFound => {
                        openid_connect::error::InvalidToken.with_source(error)
                    }
                    error => authorization::error::RbacPolicyUnavailable.with_source(error),
                })?;
            let held = if state.resource.enabled && state.user_enabled && !state.user_locked {
                effective_scope_names(&state)
                    .map_err(openid_connect::error::InvalidToken::map_source())?
            } else {
                BTreeSet::new()
            };
            ceiling.retain(|name| !is_business_scope_name(name) || held.contains(name));
        }
        usable.extend(ceiling);
    }
    let kept = names
        .into_iter()
        .filter(|name| usable.contains(*name))
        .collect::<Vec<_>>()
        .join(" ");
    let mut scope =
        ScopeSet::parse(&kept).map_err(openid_connect::error::InvalidToken::map_source())?;
    if let ScopeSubject::User(user) = subject
        && scope.has_management_scopes()
    {
        let management = ports.management.ok_or_else(invalid)?;
        let authority = management.find_user_permission_authority(user).await?;
        let held = scope
            .management_scopes()
            .into_iter()
            .filter(|scope| {
                authority
                    .as_ref()
                    .is_some_and(|authority| authority.authorizes(*scope))
            })
            .collect::<Vec<_>>();
        scope.replace_management_scopes(held);
    }
    Ok(scope)
}

#[cfg(test)]
mod tests {
    use identity_domain::openid_connect::ScopeSet;

    use super::{business_scope_names, clip_scope};

    #[test]
    fn business_scope_and_protocol_controls_are_separated() {
        let scope =
            ScopeSet::parse("openid profile orders.read user.read management.user.read").unwrap();
        assert_eq!(
            business_scope_names(&scope),
            ["orders.read".to_owned()].into_iter().collect()
        );
        assert_eq!(
            clip_scope(&scope, &["orders.read".to_owned()].into_iter().collect()),
            "openid profile orders.read"
        );
    }
}
