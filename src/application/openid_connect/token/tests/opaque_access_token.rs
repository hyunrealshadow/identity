use identity_domain::{
    authentication::{AuthenticationContextClass, SessionOid},
    client::{AccessTokenFormat, OpenIdConnectClientSettings},
    protocol::TokenEndpointAuthMethod,
};
use jiff::SignedDuration;
use serde_json::json;

use super::{
    fixtures::{
        TestAuthorityQueryRepository, build_token_service_with_client_repo,
        key_repo_with_keys_and_bindings, mock_grant_artifact_repo, sessions_with,
    },
    *,
};
use crate::{
    data_protection::DataProtector,
    domain::key::DataProtectionError,
    openid_connect::{
        settings::OpenIdConnectSettings, tests::fixtures::client::ConfiguredClientRepository,
        token::TokenRevocationParams, user_info::PrincipalClaims,
    },
    setting::Setting,
};

/// Keeps values of one purpose unreadable under another, as the real one does.
struct PurposeProtector;

#[async_trait::async_trait]
impl DataProtector for PurposeProtector {
    async fn protect(
        &self,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        Ok(URL_SAFE_NO_PAD.encode([purpose.as_bytes(), b"\0", plaintext].concat()))
    }

    async fn unprotect(&self, purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError> {
        URL_SAFE_NO_PAD
            .decode(token)
            .ok()
            .and_then(|raw| {
                raw.strip_prefix([purpose.as_bytes(), b"\0"].concat().as_slice())
                    .map(<[u8]>::to_vec)
            })
            .ok_or(DataProtectionError::InvalidProtectedPayload)
    }
}

struct Issued {
    service: TokenService,
    user_info: UserInfoService,
    user_oid: Uuid,
    auth_time: i64,
    access_token: String,
    refresh_token: String,
}

impl Issued {
    async fn validate(&self, token: &str) -> Result<PrincipalClaims, AppError> {
        self.user_info.validate_principal_access_token(token).await
    }

    fn request(token: &str) -> TokenRevocationParams {
        TokenRevocationParams {
            token: token.to_owned(),
            client_id: Some(identity_domain::protocol::identifier::client_id(Uuid::nil())),
            client_secret: Some("secret-123".to_owned()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
        }
    }
}

/// Exchange a code issued for a multi-factor session under the given formats.
async fn issue(global: AccessTokenFormat, client: Option<AccessTokenFormat>) -> Issued {
    issue_from(mock_grant_artifact_repo(), global, client).await
}

async fn issue_from(
    repo: MockGrantArtifactRepository,
    global: AccessTokenFormat,
    client: Option<AccessTokenFormat>,
) -> Issued {
    let repo = Arc::new(repo);
    let user_oid = Uuid::new_v4();
    let auth_time = Timestamp::now().as_second() - 5;
    let client_repo: Arc<dyn ClientRepository> = Arc::new(ConfiguredClientRepository {
        settings: OpenIdConnectClientSettings {
            access_token_format: client,
            ..Default::default()
        },
        methods: vec![TokenEndpointAuthMethod::ClientSecretBasic],
    });
    let sessions = || {
        sessions_with(
            UserOid::from_uuid(user_oid),
            Some(AuthenticationContextClass::MultiFactor),
            &["pwd", "otp"],
        )
    };
    let provider = Arc::new(
        crate::openid_connect::tests::fixtures::provider::test_provider(
            crate::openid_connect::provider::OpenIdProviderSettings {
                app: Setting::fixed(AppSettings {
                    domain: Some("https://identity.example.com".to_owned()),
                    ..Default::default()
                }),
                installation: Setting::fixed(InstallationSettings {
                    initialized: true,
                    ..Default::default()
                }),
                oidc: Setting::fixed(OpenIdConnectSettings {
                    default_access_token_format: global,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
    );
    let mut service =
        build_token_service_with_client_repo(repo.clone(), user_oid, client_repo.clone());
    service.provider_service = provider.clone();
    service.session_repo = sessions();
    service.data_protector = Arc::new(PurposeProtector);
    let code = repo
        .create(
            ClientOid::from_uuid(Uuid::nil()),
            ClientAuthorizationData::AuthorizationCode(AuthorizationCodeData {
                resources: Vec::new(),
                scope: "openid profile offline_access".to_owned(),
                nonce: None,
                code_challenge: Some(
                    URL_SAFE_NO_PAD.encode(Sha256::digest("verifier-123".as_bytes())),
                ),
                code_challenge_method: Some("S256".parse().unwrap()),
                user_oid: UserOid::from_uuid(user_oid),
                session_oid: SessionOid::generate(),
                protected_session_id: None,
                acr: Some(AuthenticationContextClass::MultiFactor),
                amr: vec!["pwd".to_owned(), "otp".to_owned()],
                acr_values: Vec::new(),
                auth_time: Some(auth_time),
                redirect_uri: "https://client.example.com/callback".to_owned(),
                redirect_uri_was_supplied: true,
                claims: None,
            }),
            Timestamp::now() + SignedDuration::from_mins(10),
        )
        .await
        .unwrap();
    let tokens = service
        .exchange_authorization_code(AuthorizationCodeGrantParams {
            resources: Vec::new(),
            code: PurposeProtector
                .protect("authorization-code", code.oid.as_uuid().as_bytes())
                .await
                .unwrap(),
            redirect_uri: Some("https://client.example.com/callback".to_owned()),
            client_id: Some(identity_domain::protocol::identifier::client_id(Uuid::nil())),
            client_secret: Some("secret-123".to_owned()),
            client_secret_basic: true,
            client_assertion_type: None,
            client_assertion: None,
            code_verifier: Some("verifier-123".to_owned()),
        })
        .await
        .unwrap();
    let key_repo = Arc::new(key_repo_with_keys_and_bindings(Vec::new(), Vec::new()));
    let user_info = UserInfoService::new(UserInfoServiceDependencies {
        user_repo: Arc::new(InMemoryUserRepository {
            user: test_user(user_oid),
        }),
        client_repo,
        credential_repo: Arc::new(cred_repo_with(vec![])),
        grant_artifact_repo: repo,
        key_service: Arc::new(AsymmetricKeyService::new(
            key_repo,
            Arc::new(TestAsymmetricKeyGenerator),
            test_key_jwk_generator(),
        )),
        provider_service: provider,
        session_repo: sessions(),
        authority_repo: Arc::new(TestAuthorityQueryRepository::default()),
        data_protector: Arc::new(PurposeProtector),
    });
    Issued {
        service,
        user_info,
        user_oid,
        auth_time,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token.unwrap(),
    }
}

#[tokio::test]
async fn client_format_overrides_the_global_default() {
    use AccessTokenFormat::{Jwt, Opaque};
    for (global, client, expect_jwt) in [
        (Jwt, None, true),
        (Opaque, None, false),
        (Jwt, Some(Opaque), false),
        (Opaque, Some(Jwt), true),
    ] {
        let issued = issue(global, client).await;
        assert_eq!(
            issued.access_token.contains('.'),
            expect_jwt,
            "{global:?} {client:?}"
        );
    }
}

/// No signing key is available to this validator, so nothing but the record
/// can supply the claims.
#[tokio::test]
async fn opaque_token_carries_the_authentication_of_its_record() {
    let issued = issue(AccessTokenFormat::Opaque, None).await;

    let claims = issued.validate(&issued.access_token).await.unwrap();

    assert_eq!(claims.user_oid, Some(UserOid::from_uuid(issued.user_oid)));
    assert_eq!(claims.acr, Some(AuthenticationContextClass::MultiFactor));
    assert_eq!(claims.auth_time, Some(issued.auth_time));
    assert_eq!(claims.amr, ["pwd", "otp"]);
    assert_eq!(
        claims.audience,
        [identity_domain::protocol::identifier::client_id(Uuid::nil())]
    );
    assert!(claims.scope.openid && claims.scope.profile);
}

#[tokio::test]
async fn introspection_describes_an_opaque_token() {
    let issued = issue(AccessTokenFormat::Opaque, None).await;

    let result = issued
        .service
        .introspect_token(Issued::request(&issued.access_token))
        .await
        .unwrap();

    assert_eq!(result["active"], true);
    assert_eq!(result["token_type"], "Bearer");
    assert_eq!(
        result["sub"],
        identity_domain::protocol::identifier::user_subject(issued.user_oid)
    );
    assert_eq!(
        result["aud"],
        json!([identity_domain::protocol::identifier::client_id(Uuid::nil())])
    );
    assert_eq!(result["auth_time"], json!(issued.auth_time));
    assert_eq!(
        result["acr"],
        json!(AuthenticationContextClass::MultiFactor.as_str())
    );
}

#[tokio::test]
async fn revocation_reaches_the_record_an_opaque_token_names() {
    let revoked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut repo = mock_grant_artifact_repo();
    repo.expect_revoke_access_token_for_client().returning({
        let revoked = revoked.clone();
        move |oid, _, _| {
            revoked.lock().unwrap().push(oid.as_uuid());
            Ok(())
        }
    });
    let issued = issue_from(repo, AccessTokenFormat::Opaque, None).await;

    issued
        .service
        .revoke_token(Issued::request(&issued.access_token))
        .await
        .unwrap();

    let named = PurposeProtector
        .unprotect("access-token", &issued.access_token)
        .await
        .unwrap();
    assert_eq!(
        *revoked.lock().unwrap(),
        [Uuid::from_slice(&named).unwrap()]
    );
}

#[tokio::test]
async fn refresh_token_is_not_an_access_token() {
    let issued = issue(AccessTokenFormat::Opaque, None).await;

    assert!(issued.validate(&issued.refresh_token).await.is_err());
    assert!(issued.validate("not-a-token").await.is_err());
}
