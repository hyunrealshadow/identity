use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use identity_domain::auth::SessionOid;
use serde_json::{Value, from_slice};

use crate::openid_connect::tests::fixtures::scope_catalog::TestScopeCatalog;

use crate::openid_connect::token::tests::{fixtures::*, *};

#[tokio::test]
async fn custom_scopes_round_trip_through_code_tokens_and_narrowed_refresh() {
    let repo = Arc::new(mock_client_auth_repo());
    let user_oid = Uuid::new_v4();
    let mut service =
        build_token_service_with_key(repo.clone(), key_for_algorithm("RS256"), user_oid);
    let resource = business_resource("urn:orders", &["orders.read", "orders.write"]);
    let user_state = delegated_user_state(&resource, UserOid(user_oid));
    let rbac = TestRbacRepository::shared(vec![user_state]);
    let provider = Arc::try_unwrap(provider_service())
        .ok()
        .unwrap()
        .with_scope_catalog(Arc::new(TestScopeCatalog(vec![
            "openid".into(),
            "offline_access".into(),
            "orders.read".into(),
            "orders.write".into(),
        ])))
        .with_resource_repo(Arc::new(
            TestOAuthResources::new(vec![oauth_resource(
                "urn:orders",
                &["orders.read", "orders.write"],
            )])
            .with_client_ceiling(
                Uuid::nil(),
                "urn:orders",
                &["openid", "offline_access", "orders.read", "orders.write"],
            ),
        ))
        .with_rbac_authorization_repository(rbac.clone());
    service.provider_service = Arc::new(provider);
    service = service.with_rbac_authorization_repository(rbac.clone());
    service.client_repo = Arc::new(AssignedScopesClientRepository {
        scopes: vec![
            "openid".into(),
            "offline_access".into(),
            "orders.read".into(),
            "orders.write".into(),
        ],
    });

    let verifier = "verifier-custom-scopes";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let record = repo
        .create(
            Uuid::nil(),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: vec!["urn:orders".into()],
                scope: "openid offline_access orders.read orders.write".into(),
                nonce: None,
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: user_oid.to_string(),
                session_oid: SessionOid::from(Uuid::new_v4()),
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: vec![],
                acr_values: Vec::new(),
                claims: None,
                redirect_uri: "https://client.example.com/callback".into(),
                redirect_uri_was_supplied: true,
            }),
            Utc::now() + Duration::minutes(10),
        )
        .await
        .unwrap();
    let response = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: vec!["urn:orders".into()],
            code: STANDARD.encode(record.oid.as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".into()),
            client_id: Some(identity_domain::openid_connect::identifier::client_id(
                Uuid::nil(),
            )),
            client_secret: Some("secret-123".into()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some(verifier.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        response.scope,
        "openid offline_access orders.read orders.write"
    );
    let payload: Value = from_slice(
        &URL_SAFE_NO_PAD
            .decode(response.access_token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload["scope"], response.scope);
    // The JWT carries only RFC 9068 and OIDC authentication claims.
    let mut claim_names = payload
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    claim_names.sort_unstable();
    assert_eq!(
        claim_names,
        [
            "amr",
            "aud",
            "client_id",
            "exp",
            "iat",
            "iss",
            "jti",
            "scope",
            "sid",
            "sub"
        ]
    );
    let refresh = RefreshTokenGrantParams {
        resources: vec!["urn:orders".into()],
        refresh_token: response.refresh_token.unwrap(),
        scope: Some("orders.read".into()),
        client_id: Some(identity_domain::openid_connect::identifier::client_id(
            Uuid::nil(),
        )),
        client_secret: Some("secret-123".into()),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
    };
    // A refreshed token carries the permissions held now. The grant is kept, so
    // a restored permission returns without a new authorization.
    let mut current = refresh.clone();
    current.scope = None;
    rbac.set_roles_enabled(false);
    let without_role = service
        .exchange_refresh_token(current.clone())
        .await
        .unwrap();
    assert_eq!(without_role.scope, "openid offline_access");
    rbac.set_roles_enabled(true);
    current.refresh_token = without_role.refresh_token.unwrap();
    let restored = service.exchange_refresh_token(current).await.unwrap();
    assert_eq!(
        restored.scope,
        "openid offline_access orders.read orders.write"
    );
    let refresh = RefreshTokenGrantParams {
        refresh_token: restored.refresh_token.unwrap(),
        ..refresh
    };
    let mut expansion = refresh.clone();
    expansion.scope = Some("orders".into());
    assert!(service.exchange_refresh_token(expansion).await.is_err());
    let narrowed = service.exchange_refresh_token(refresh).await.unwrap();
    assert_eq!(narrowed.scope, "orders.read");
    assert!(narrowed.id_token.is_none());
}
