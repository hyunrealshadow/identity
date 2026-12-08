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

#[tokio::test]
async fn wildcard_requests_expand_known_names_at_any_depth_without_crossing_boundaries() {
    let provider = crate::openid_connect::tests::fixtures::provider::test_provider(
        OpenIdProviderSettings::default(),
    )
    .with_authority_query_repository(Arc::new(
        TestAuthorityQueryRepository::default().with_scope_catalog(Arc::new(TestScopeCatalog(
            vec![
                "openid".into(),
                "user.read".into(),
                "user.write".into(),
                "orders.read".into(),
                "orders.item.read".into(),
                "orders2.read".into(),
                "management.unknown".into(),
            ],
        ))),
    ));
    let scopes = provider
        .resolve_scope("openid user.* orders.*")
        .await
        .unwrap();
    assert!(!scopes.has_patterns());
    assert!(scopes.allows(ApiScope::UserRead));
    assert!(scopes.allows(ApiScope::UserWrite));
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
    let management = provider.resolve_scope("management.*").await.unwrap();
    assert_eq!(
        management.management_scopes().len(),
        ManagementScope::ALL.len()
    );
    assert!(!management.has_patterns());
    assert!(!management.matches("management.unknown"));
    for invalid in [
        "missing.*",
        "management.unknown.*",
        "orders.*.read",
        "orders..*",
        "*",
    ] {
        assert!(provider.resolve_scope(invalid).await.is_err(), "{invalid}");
    }
}
