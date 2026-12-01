use std::sync::Arc;

use identity_domain::{
    authorization::ManagementScope,
    openid_connect::{
        API_RESOURCE, ApiScope, model::claim::StandardScopes, resource::OAuthResource,
    },
};

use super::{
    rbac::{TestOAuthResources, TestRbacRepository},
    scope_catalog::TestScopeCatalog,
};
use crate::openid_connect::provider::{
    OpenIdProviderPorts, OpenIdProviderService, OpenIdProviderSettings,
};

/// A provider that knows the built-in scopes and the GraphQL resource.
pub(in crate::openid_connect) fn test_provider(
    settings: OpenIdProviderSettings,
) -> OpenIdProviderService {
    let scopes: Vec<String> = [
        StandardScopes::OPENID,
        StandardScopes::PROFILE,
        StandardScopes::EMAIL,
        StandardScopes::ADDRESS,
        StandardScopes::PHONE,
        StandardScopes::OFFLINE_ACCESS,
        ApiScope::USER_WRITE,
        ApiScope::USER_READ,
        ApiScope::SESSION_REVOKE,
        ApiScope::SESSION_READ,
        ApiScope::PASSWORD_CHANGE,
    ]
    .map(str::to_owned)
    .to_vec();
    let resource = OAuthResource {
        uri: API_RESOURCE.to_owned(),
        scopes: scopes
            .iter()
            .cloned()
            .chain(
                ManagementScope::ALL
                    .into_iter()
                    .map(|scope| scope.name().to_owned()),
            )
            .collect(),
        enabled: true,
    };
    OpenIdProviderService::new(
        settings,
        OpenIdProviderPorts {
            resource_repo: TestOAuthResources::shared(vec![resource]),
            rbac_authorization_repo: TestRbacRepository::shared(Vec::new()),
            scope_catalog: Arc::new(TestScopeCatalog(scopes)),
        },
    )
}
