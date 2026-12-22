use crate::openid_connect::tests::fixtures::{
    rbac::TestAuthorityQueryRepository, scope_catalog::TestScopeCatalog,
};

use super::*;
use identity_domain::{
    authorization::catalog::ManagementScope,
    protocol::{ApiScope, StandardScopes},
};

#[tokio::test]
async fn validation_uses_catalog_and_discovery_lists_only_standard_scopes() {
    let provider =
        crate::openid_connect::tests::fixtures::provider::test_provider(OpenIdProviderSettings {
            app: Setting::fixed(AppSettings {
                console_domain: None,
                domain: Some("https://identity.example.com".to_owned()),
                ..Default::default()
            }),
            installation: Setting::fixed(InstallationSettings {
                initialized: true,
                initialized_at: None,
            }),
            ..Default::default()
        })
        .with_authority_query_repository(Arc::new(
            TestAuthorityQueryRepository::default().with_scope_catalog(Arc::new(TestScopeCatalog(
                vec!["openid".into(), "orders.read".into()],
            ))),
        ));
    // The scope catalog grows with every API resource; discovery publishes only standard OIDC scopes.
    let discovery = provider.discovery_metadata().await.unwrap();
    assert_eq!(
        discovery.scopes_supported,
        Some(
            StandardScopes::ALL
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        )
    );
    provider
        .validate_scope_names("openid orders.read orders.read")
        .await
        .unwrap();
    for scope in ["profile", "orders", "orders.write", "orders\tread"] {
        assert_eq!(
            provider
                .validate_scope_names(scope)
                .await
                .unwrap_err()
                .code(),
            10009
        );
    }
}

fn provider_with_scopes(names: &[&str]) -> OpenIdProviderService {
    crate::openid_connect::tests::fixtures::provider::test_provider(
        OpenIdProviderSettings::default(),
    )
    .with_authority_query_repository(Arc::new(
        TestAuthorityQueryRepository::default().with_scope_catalog(Arc::new(TestScopeCatalog(
            names.iter().map(|name| (*name).to_owned()).collect(),
        ))),
    ))
}

#[tokio::test]
async fn wildcard_requests_expand_known_names_at_any_depth_without_crossing_boundaries() {
    let provider = provider_with_scopes(&[
        "openid",
        "offline_access",
        "self.read",
        "self.write",
        "orders.read",
        "orders.item.read",
        "orders2.read",
    ]);
    let scopes = provider
        .resolve_scope("openid self.* orders.*")
        .await
        .unwrap();
    assert!(!scopes.has_patterns());
    assert!(scopes.allows(ApiScope::SelfRead));
    assert!(scopes.allows(ApiScope::SelfWrite));
    assert!(scopes.matches("orders.read"));
    assert!(scopes.matches("orders.item.read"));
    assert!(!scopes.matches("orders2.read"));
    assert_eq!(
        provider
            .resolve_scope("orders.item.*")
            .await
            .unwrap()
            .names(),
        ["orders.item.read"]
    );
    let everything = provider.resolve_scope("*").await.unwrap();
    assert_eq!(
        everything.management_scopes().len(),
        ManagementScope::ALL.len()
    );
    assert!(!everything.has_patterns());
    assert!(everything.matches("orders2.read"));
    assert!(!everything.openid);
    assert!(!everything.offline_access);
    for invalid in ["missing.*", "user.unknown.*", "orders.*.read", "orders..*"] {
        assert!(provider.resolve_scope(invalid).await.is_err(), "{invalid}");
    }
}

#[tokio::test]
async fn selectors_stay_within_the_bound_while_exact_names_are_left_to_the_caller() {
    let provider = provider_with_scopes(&["openid", "self.read", "self.write"]);
    let allowed = ["openid", "self.read", "user.read"]
        .map(str::to_owned)
        .into();
    let expand = |scope: &'static str| provider.expand_scope(&[], scope, Some(&allowed));

    assert_eq!(
        expand("openid *").await.unwrap().to_scope_string(),
        "openid self.read user.read"
    );
    assert_eq!(
        expand("self.* self.write").await.unwrap().to_scope_string(),
        "self.write self.read"
    );
    assert!(expand("client.*").await.is_err());
}

#[tokio::test]
async fn another_resource_keeps_its_own_meaning_for_built_in_names() {
    let provider = provider_with_scopes(&["user.read", "orders.read"]);
    let scopes = provider
        .resolve_scope_for_resources(&["https://orders.example/api".to_owned()], "*")
        .await
        .unwrap();
    assert_eq!(scopes.names(), ["orders.read", "user.read"]);
    assert!(!scopes.has_management_scopes());
    assert!(!scopes.has_api_scopes());
}
