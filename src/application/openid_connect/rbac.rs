//! Business RBAC issuance policy and the live scope of a credential.
//!
//! The helpers here never infer authority from a scope name, role key or
//! audience. A credential's scope only narrows what its client and user may do
//! now; it records no authority of its own.

use std::{collections::BTreeSet, sync::Arc};

use identity_domain::{
    authorization::{
        AuthorityQueryError, AuthorityQueryRepository, STANDARD_OIDC_SCOPES, effective_scope_names,
    },
    client::OpenIdConnectClient,
    oauth_grant::AccessTokenPrincipal,
    protocol::{API_RESOURCE, ScopeSet},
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

/// Permissions of an external API resource: neither protocol controls nor
/// scopes of the built-in GraphQL resource. The set knows its target, so equal
/// spellings are not confused.
#[must_use]
pub(crate) fn business_scope_names(scope: &ScopeSet) -> BTreeSet<String> {
    scope.custom_scopes().map(str::to_owned).collect()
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
    pub authority: &'a Arc<dyn AuthorityQueryRepository>,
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
            && ceiling
                .iter()
                .any(|name| !STANDARD_OIDC_SCOPES.contains(&name.as_str()))
        {
            let state = ports
                .authority
                .authorization_state(user, resource)
                .await
                .map_err(|error| match error {
                    AuthorityQueryError::ResourceNotFound | AuthorityQueryError::UserNotFound => {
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
            ceiling.retain(|name| {
                STANDARD_OIDC_SCOPES.contains(&name.as_str()) || held.contains(name)
            });
        }
        usable.extend(ceiling);
    }
    let kept = names
        .into_iter()
        .filter(|name| usable.contains(*name))
        .collect::<Vec<_>>()
        .join(" ");
    let mut scope = ScopeSet::parse_for_resources(&kept, resources)
        .map_err(openid_connect::error::InvalidToken::map_source())?;
    if let ScopeSubject::User(user) = subject
        && scope.has_management_scopes()
    {
        let authority = ports.authority.find_user_permission_authority(user).await?;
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
    use identity_domain::protocol::ScopeSet;

    use super::{business_scope_names, clip_scope};

    #[test]
    fn business_scope_and_protocol_controls_are_separated() {
        let scope = ScopeSet::parse("openid profile orders.read self.read user.read").unwrap();
        assert_eq!(
            business_scope_names(&scope),
            ["orders.read".to_owned()].into_iter().collect()
        );
        assert_eq!(
            clip_scope(&scope, &["orders.read".to_owned()].into_iter().collect()),
            "openid profile orders.read"
        );
    }

    #[test]
    fn a_built_in_name_at_another_resource_is_a_business_scope() {
        let resources = ["https://orders.example/api".to_owned()];
        let scope =
            ScopeSet::parse_for_resources("openid user.read self.read", &resources).unwrap();
        assert_eq!(
            business_scope_names(&scope),
            ["self.read".to_owned(), "user.read".to_owned()]
                .into_iter()
                .collect()
        );
    }
}
