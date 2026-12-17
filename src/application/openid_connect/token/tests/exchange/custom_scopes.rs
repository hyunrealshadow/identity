use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identity_domain::{
    authentication::SessionOid,
    oauth_grant::{AccessTokenData, AccessTokenPrincipal},
};
use jiff::SignedDuration;
use serde_json::{Value, from_slice};

use crate::openid_connect::{
    tests::fixtures::scope_catalog::TestScopeCatalog, token::TokenRevocationParams,
};

use crate::openid_connect::token::tests::{fixtures::*, *};

#[tokio::test]
async fn custom_scopes_round_trip_through_code_tokens_and_narrowed_refresh() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let mut service =
        build_token_service_with_key(repo.clone(), key_for_algorithm("RS256"), user_oid);
    let resource = business_resource("urn:orders", &["orders.read", "orders.write"]);
    let user_state = delegated_user_state(&resource, UserOid::from_uuid(user_oid));
    let rbac = TestRbacRepository::shared(vec![user_state]);
    let authority = Arc::new(
        TestAuthorityQueryRepository::default()
            .with_scope_catalog(Arc::new(TestScopeCatalog(vec![
                "openid".into(),
                "offline_access".into(),
                "orders.read".into(),
                "orders.write".into(),
            ])))
            .with_resources(Arc::new(
                TestOAuthResources::new(vec![oauth_resource(
                    "urn:orders",
                    &["orders.read", "orders.write"],
                )])
                .with_client_ceiling(
                    ClientOid::from_uuid(Uuid::nil()),
                    "urn:orders",
                    &["openid", "offline_access", "orders.read", "orders.write"],
                ),
            ))
            .with_rbac(rbac.clone()),
    );
    let provider = Arc::try_unwrap(provider_service())
        .ok()
        .unwrap()
        .with_authority_query_repository(authority.clone());
    service.provider_service = Arc::new(provider);
    service = service.with_authority_query_repository(authority);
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
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: vec!["urn:orders".into()],
                scope: "openid offline_access orders.read orders.write".into(),
                nonce: None,
                code_challenge: Some(challenge),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: vec![],
                acr_values: Vec::new(),
                claims: None,
                redirect_uri: "https://client.example.com/callback".into(),
                redirect_uri_was_supplied: true,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();
    let response = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: vec!["urn:orders".into()],
            code: STANDARD.encode(record.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".into()),
            client_id: Some(identity_domain::protocol::identifier::client_id(Uuid::nil())),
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
        client_id: Some(identity_domain::protocol::identifier::client_id(Uuid::nil())),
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

#[tokio::test]
async fn removing_protocol_scopes_and_disabling_resource_enforces_live_ceilings() {
    let repo = Arc::new(mock_grant_artifact_repo());
    let user_oid = Uuid::new_v4();
    let mut service =
        build_token_service_with_key(repo.clone(), key_for_algorithm("RS256"), user_oid);
    let resource = business_resource("urn:orders", &["orders.read"]);
    let rbac = TestRbacRepository::shared(vec![delegated_user_state(
        &resource,
        UserOid::from_uuid(user_oid),
    )]);
    let resources = Arc::new(
        TestOAuthResources::new(vec![oauth_resource("urn:orders", &["orders.read"])])
            .with_client_ceiling(
                ClientOid::from_uuid(Uuid::nil()),
                "urn:orders",
                &["openid", "profile", "offline_access", "orders.read"],
            ),
    );
    let authority = Arc::new(
        TestAuthorityQueryRepository::default()
            .with_scope_catalog(Arc::new(TestScopeCatalog(vec![
                "openid".into(),
                "profile".into(),
                "offline_access".into(),
                "orders.read".into(),
            ])))
            .with_resources(resources.clone())
            .with_rbac(rbac.clone()),
    );
    let provider = Arc::try_unwrap(provider_service())
        .ok()
        .unwrap()
        .with_authority_query_repository(authority.clone());
    service.provider_service = Arc::new(provider);
    service = service.with_authority_query_repository(authority);
    service.client_repo = Arc::new(AssignedScopesClientRepository {
        scopes: vec![
            "openid".into(),
            "profile".into(),
            "offline_access".into(),
            "orders.read".into(),
        ],
    });

    let client_id = identity_domain::protocol::identifier::client_id(Uuid::nil());

    // 1. Introspection on an identity-only token (aud: [client_id]) drops removed
    //    protocol scopes and becomes inactive when all scopes are removed.
    let identity_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: "openid profile".into(),
                resources: Vec::new(),
                user_oid: Some(UserOid::from_uuid(user_oid)),
                principal: AccessTokenPrincipal::User,
                session_oid: Some(SessionOid::generate()),
                protected_session_id: None,
                authorization_code_oid: None,
                refresh_token_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
                claims: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();
    let (key_id, private_key_pem, alg) = service.load_signing_key().await.unwrap();
    let issuer = service.provider_service.issuer().unwrap();
    let client = service
        .client_repo
        .find_by_oid(ClientOid::from_uuid(Uuid::nil()))
        .await
        .unwrap()
        .unwrap();
    let user = service
        .user_repo
        .find_by_oid(UserOid::from_uuid(user_oid))
        .await
        .unwrap()
        .unwrap();
    let identity_jwt = service
        .issue_access_token(crate::openid_connect::signing::AccessTokenJwtInput {
            resources: &[],
            token_oid: identity_domain::oauth_grant::AccessTokenOid::from_uuid(
                identity_record.oid.as_uuid(),
            ),
            key_id: &key_id,
            private_key_pem: &private_key_pem,
            alg,
            issuer: &issuer,
            audience: &client_id,
            client_id: &client_id,
            subject: &identity_domain::protocol::identifier::user_subject(user_oid),
            principal: AccessTokenPrincipal::User,
            client: &client,
            user: Some(&user),
            protected_session_id: None,
            scope: "openid profile",
            auth_time: None,
            acr: None,
            amr: &[],
        })
        .await
        .unwrap();

    let introspect = |token: String| TokenRevocationParams {
        token,
        client_id: Some(client_id.clone()),
        client_secret: Some("secret-123".into()),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
    };

    resources.replace_client_ceiling(
        ClientOid::from_uuid(Uuid::nil()),
        "urn:orders",
        &["profile", "orders.read"],
    );
    let partial = service
        .introspect_token(introspect(identity_jwt.clone()))
        .await
        .unwrap();
    assert_eq!(partial["active"], true);
    assert_eq!(partial["scope"], "profile");

    resources.replace_client_ceiling(
        ClientOid::from_uuid(Uuid::nil()),
        "urn:orders",
        &["orders.read"],
    );
    let inactive = service
        .introspect_token(introspect(identity_jwt))
        .await
        .unwrap();
    assert_eq!(inactive["active"], false);

    // 2. Authorization code exchange omits id_token and refresh_token when
    //    `openid` and `offline_access` are removed from the client, and rejects
    //    if no usable scopes remain.
    let verifier = "verifier-protocol-removal";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let make_code = |scope: &str| {
        let repo = repo.clone();
        let challenge = challenge.clone();
        let scope = scope.to_owned();
        async move {
            repo.create(
                ClientOid::from_uuid(Uuid::nil()),
                ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                    resources: vec!["urn:orders".into()],
                    scope,
                    nonce: None,
                    code_challenge: Some(challenge),
                    code_challenge_method: Some("S256".parse().unwrap()),
                    user_oid: UserOid::from_uuid(user_oid),
                    session_oid: SessionOid::generate(),
                    protected_session_id: None,
                    auth_time: None,
                    acr: None,
                    amr: vec![],
                    acr_values: Vec::new(),
                    claims: None,
                    redirect_uri: "https://client.example.com/callback".into(),
                    redirect_uri_was_supplied: true,
                }),
                Timestamp::now() + SignedDuration::from_mins(10),
            )
            .await
            .unwrap()
        }
    };

    let code_business = make_code("openid offline_access orders.read").await;
    let exchanged = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: vec!["urn:orders".into()],
            code: STANDARD.encode(code_business.oid.as_uuid().as_bytes()),
            redirect_uri: Some("https://client.example.com/callback".into()),
            client_id: Some(client_id.clone()),
            client_secret: Some("secret-123".into()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some(verifier.into()),
        })
        .await
        .unwrap();
    assert_eq!(exchanged.scope, "orders.read");
    assert!(exchanged.id_token.is_none());
    assert!(exchanged.refresh_token.is_none());

    // Disabling the resource makes the business access token (even if it held
    // `openid`) introspect as inactive.
    resources.replace_client_ceiling(
        ClientOid::from_uuid(Uuid::nil()),
        "urn:orders",
        &["openid", "offline_access", "orders.read"],
    );
    let biz_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AccessToken(AccessTokenData {
                scope: "openid orders.read".into(),
                resources: vec!["urn:orders".into()],
                user_oid: Some(UserOid::from_uuid(user_oid)),
                principal: AccessTokenPrincipal::User,
                session_oid: Some(SessionOid::generate()),
                protected_session_id: None,
                authorization_code_oid: None,
                refresh_token_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
                claims: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();
    let biz_jwt = service
        .issue_access_token(crate::openid_connect::signing::AccessTokenJwtInput {
            resources: &["urn:orders".into()],
            token_oid: identity_domain::oauth_grant::AccessTokenOid::from_uuid(
                biz_record.oid.as_uuid(),
            ),
            key_id: &key_id,
            private_key_pem: &private_key_pem,
            alg,
            issuer: &issuer,
            audience: "urn:orders",
            client_id: &client_id,
            subject: &identity_domain::protocol::identifier::user_subject(user_oid),
            principal: AccessTokenPrincipal::User,
            client: &client,
            user: Some(&user),
            protected_session_id: None,
            scope: "openid orders.read",
            auth_time: None,
            acr: None,
            amr: &[],
        })
        .await
        .unwrap();
    resources.set_resource_enabled("urn:orders", false);
    assert_eq!(
        service.introspect_token(introspect(biz_jwt)).await.unwrap()["active"],
        false
    );
    resources.set_resource_enabled("urn:orders", true);

    // Code with only `orders.read` fails when the user loses the role (no empty-scope token).
    rbac.set_roles_enabled(false);
    let code_empty = make_code("orders.read").await;
    assert!(
        service
            .exchange_authorization_code(AuthorizationCodeGrantParams {
                resources: vec!["urn:orders".into()],
                code: STANDARD.encode(code_empty.oid.as_uuid().as_bytes()),
                redirect_uri: Some("https://client.example.com/callback".into()),
                client_id: Some(client_id.clone()),
                client_secret: Some("secret-123".into()),
                client_secret_basic: true,
                client_assertion_type: None,
                client_assertion: None,
                code_verifier: Some(verifier.into()),
            })
            .await
            .is_err()
    );

    // 3. Refresh fails if all remaining usable scopes disappear, or if `offline_access`
    //    is removed from the client; and omits `id_token` when `openid` is removed.
    let refresh_record = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                scope: "orders.read".into(),
                resources: vec!["urn:orders".into()],
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: Some(SessionOid::generate()),
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                acr_values: Vec::new(),
                rotated_from: None,
                authorization_code_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
            }),
            Timestamp::now() + SignedDuration::from_hours(24 * 7),
        )
        .await
        .unwrap();
    let refresh_params = RefreshTokenGrantParams {
        resources: vec!["urn:orders".into()],
        refresh_token: STANDARD.encode(refresh_record.oid.as_uuid().as_bytes()),
        scope: None,
        client_id: Some(client_id.clone()),
        client_secret: Some("secret-123".into()),
        client_secret_basic: true,
        client_assertion_type: None,
        client_assertion: None,
    };
    // `rbac` roles are still disabled -> usable_scope is empty -> rejected.
    assert!(
        service
            .exchange_refresh_token(refresh_params.clone())
            .await
            .is_err()
    );

    // Re-enable role, remove `offline_access` from client -> rejected.
    rbac.set_roles_enabled(true);
    resources.replace_client_ceiling(
        ClientOid::from_uuid(Uuid::nil()),
        "urn:orders",
        &["orders.read"],
    );
    assert!(
        service
            .exchange_refresh_token(refresh_params)
            .await
            .is_err()
    );

    // Restore `offline_access` without `openid` on an `openid offline_access orders.read`
    // refresh token -> succeeds without `id_token`.
    resources.replace_client_ceiling(
        ClientOid::from_uuid(Uuid::nil()),
        "urn:orders",
        &["offline_access", "orders.read"],
    );
    let oidc_refresh = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::RefreshToken(RefreshTokenData {
                scope: "openid offline_access orders.read".into(),
                resources: vec!["urn:orders".into()],
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: Some(SessionOid::generate()),
                protected_session_id: None,
                auth_time: None,
                acr: None,
                amr: Vec::new(),
                acr_values: Vec::new(),
                rotated_from: None,
                authorization_code_oid: None,
                device_authorization_oid: None,
                client_authentication_mode: None,
            }),
            Timestamp::now() + SignedDuration::from_hours(24 * 7),
        )
        .await
        .unwrap();
    let refreshed = service
        .exchange_refresh_token(RefreshTokenGrantParams {
            resources: vec!["urn:orders".into()],
            refresh_token: STANDARD.encode(oidc_refresh.oid.as_uuid().as_bytes()),
            scope: None,
            client_id: Some(client_id),
            client_secret: Some("secret-123".into()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        })
        .await
        .unwrap();
    assert_eq!(refreshed.scope, "offline_access orders.read");
    assert!(refreshed.id_token.is_none());
}
