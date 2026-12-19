use identity_domain::client::{ClientCredentialData, GrantType, OpenIdConnectClientPlatformType};
use identity_domain::protocol::TokenEndpointAuthMethod;

use super::{new_secret, parse_jwks_uri, validate_settings};
use crate::{
    authorization::ManagementAuthority,
    client::{ClientPlatform, ClientProtocolSettings, derived_auth_methods},
    error::{code::AppErrorCode, codes::client::ClientErrorCode},
};

fn settings(
    platforms: Vec<(OpenIdConnectClientPlatformType, &[&str])>,
    grant_types: &[GrantType],
    method: TokenEndpointAuthMethod,
) -> ClientProtocolSettings {
    ClientProtocolSettings {
        platforms: platforms
            .into_iter()
            .map(|(platform, uris)| ClientPlatform {
                platform,
                redirect_uris: uris.iter().map(|uri| (*uri).to_owned()).collect(),
            })
            .collect(),
        post_logout_redirect_uris: Vec::new(),
        grant_types: grant_types.to_vec(),
        // Submitted methods are ignored; only the public flow switch counts.
        token_endpoint_auth_methods: vec![method],
        allow_public_client_flow: method == TokenEndpointAuthMethod::None,
        require_pushed_authorization_requests: false,
        skip_consent: false,
        cors_enabled: false,
        oauth_version: None,
        access_token_format: None,
        include_scoped_claims_in_id_token: false,
        include_scoped_claims_in_access_token: false,
    }
}

fn rejected(settings: ClientProtocolSettings) -> u32 {
    validate_settings(settings).unwrap_err().code()
}

#[test]
fn web_settings_are_normalized_without_changing_redirect_spelling() {
    let validated = validate_settings(settings(
        vec![(
            OpenIdConnectClientPlatformType::Web,
            &[
                " https://app.example.com/Callback ",
                "https://app.example.com/Callback",
                "http://localhost:3000/cb",
            ],
        )],
        &[GrantType::RefreshToken, GrantType::AuthorizationCode],
        TokenEndpointAuthMethod::ClientSecretBasic,
    ))
    .unwrap();
    assert_eq!(
        validated.platforms[0].redirect_uris,
        [
            "https://app.example.com/Callback",
            "http://localhost:3000/cb"
        ]
    );
    assert_eq!(
        validated.grant_types,
        [GrantType::AuthorizationCode, GrantType::RefreshToken]
    );
}

#[test]
fn redirect_schemes_follow_the_platform() {
    let custom = ["com.example.app:/callback"];
    assert!(
        validate_settings(settings(
            vec![(OpenIdConnectClientPlatformType::Native, &custom)],
            &[GrantType::AuthorizationCode],
            TokenEndpointAuthMethod::None,
        ))
        .is_ok()
    );
    for (platform, uri) in [
        (
            OpenIdConnectClientPlatformType::Web,
            "com.example.app:/callback",
        ),
        (
            OpenIdConnectClientPlatformType::Web,
            "http://app.example.com/cb",
        ),
        (
            OpenIdConnectClientPlatformType::Web,
            "https://app.example.com/cb#part",
        ),
        (OpenIdConnectClientPlatformType::Web, "/relative"),
    ] {
        assert_eq!(
            rejected(settings(
                vec![(platform, &[uri])],
                &[GrantType::AuthorizationCode],
                TokenEndpointAuthMethod::ClientSecretBasic,
            )),
            ClientErrorCode::InvalidRedirectUri.code(),
            "{uri}"
        );
    }
}

#[test]
fn grant_and_authentication_combinations_are_enforced() {
    let web = || {
        vec![(
            OpenIdConnectClientPlatformType::Web,
            &["https://app.example.com/cb"][..],
        )]
    };
    for (platforms, grants, method, code) in [
        (
            web(),
            vec![GrantType::Implicit],
            TokenEndpointAuthMethod::ClientSecretBasic,
            ClientErrorCode::UnsupportedGrantType,
        ),
        (
            web(),
            vec![],
            TokenEndpointAuthMethod::ClientSecretBasic,
            ClientErrorCode::InvalidGrantTypes,
        ),
        (
            web(),
            vec![GrantType::RefreshToken, GrantType::ClientCredentials],
            TokenEndpointAuthMethod::ClientSecretBasic,
            ClientErrorCode::RefreshTokenRequiresInteractiveGrant,
        ),
        (
            Vec::new(),
            vec![GrantType::AuthorizationCode],
            TokenEndpointAuthMethod::ClientSecretBasic,
            ClientErrorCode::RedirectUriRequired,
        ),
        (
            vec![
                (
                    OpenIdConnectClientPlatformType::Web,
                    &["https://a.example.com/cb"][..],
                ),
                (
                    OpenIdConnectClientPlatformType::Web,
                    &["https://b.example.com/cb"][..],
                ),
            ],
            vec![GrantType::AuthorizationCode],
            TokenEndpointAuthMethod::ClientSecretBasic,
            ClientErrorCode::DuplicatePlatform,
        ),
    ] {
        assert_eq!(
            rejected(settings(platforms, &grants, method)),
            code.code(),
            "{code:?}"
        );
    }
    // A machine client needs no redirect URI.
    assert!(
        validate_settings(settings(
            Vec::new(),
            &[GrantType::ClientCredentials],
            TokenEndpointAuthMethod::ClientSecretPost,
        ))
        .is_ok()
    );
}

#[test]
fn auth_methods_follow_credentials_and_the_public_flow() {
    use TokenEndpointAuthMethod::{
        ClientSecretBasic, ClientSecretPost, None as NoAuth, PrivateKeyJwt,
    };
    assert!(derived_auth_methods(false, false, false).is_empty());
    assert_eq!(
        derived_auth_methods(true, false, false),
        [ClientSecretBasic, ClientSecretPost]
    );
    assert_eq!(derived_auth_methods(false, true, false), [PrivateKeyJwt]);
    assert_eq!(
        derived_auth_methods(true, true, true),
        [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt, NoAuth]
    );
}

#[test]
fn submitted_auth_methods_are_ignored() {
    // Client credentials no longer depends on a declared method: the client
    // simply cannot authenticate until it has a credential.
    let validated = validate_settings(settings(
        Vec::new(),
        &[GrantType::ClientCredentials],
        TokenEndpointAuthMethod::PrivateKeyJwt,
    ))
    .unwrap();
    assert!(validated.token_endpoint_auth_methods.is_empty());
    assert!(!validated.allow_public_client_flow);
}

#[test]
fn jwks_uris_must_be_public_https() {
    assert!(parse_jwks_uri(" https://client.example.com/.well-known/jwks.json ").is_ok());
    for uri in [
        "",
        "http://client.example.com/jwks",
        "https://localhost/jwks",
        "https://10.0.0.1/jwks",
        "https://user:pass@client.example.com/jwks",
        "https://client.example.com/jwks#keys",
        "not a url",
    ] {
        assert_eq!(
            parse_jwks_uri(uri).unwrap_err().code(),
            ClientErrorCode::InvalidJwksUri.code(),
            "{uri}"
        );
    }
}

#[test]
fn issued_secrets_are_random_sealed_and_never_debug_printed() {
    let sealer = crate::secret::testing::test_sealer();
    let first = new_secret(&sealer, 30).unwrap();
    let second = new_secret(&sealer, 30).unwrap();
    assert_ne!(first.plaintext, second.plaintext);
    assert!(first.plaintext.len() >= 43);
    assert!(!format!("{first:?}").contains(&first.plaintext));
    assert_eq!(
        sealer
            .open_record(
                first.credential.oid.as_uuid(),
                identity_domain::secret::held(first.credential.data),
            )
            .unwrap(),
        ClientCredentialData::ClientSecret {
            secret: first.plaintext.clone(),
        }
    );
    assert_eq!(
        first.credential.hint,
        first.plaintext[first.plaintext.len() - 4..]
    );
}

#[tokio::test]
async fn cors_origins_refresher_runs_for_cors_affecting_client_mutations_only() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;
    use identity_domain::{
        authentication::SessionOid,
        authorization::{ActorContext, HumanAuthenticationContext, ManagementScope, RequestId},
        client::{
            AddClientCredentialTransaction, Client, ClientCredentialRecord,
            ClientCredentialRepository, ClientCredentialResult, ClientCredentialRevokeResult,
            ClientCredentialSummary, ClientCredentialType, ClientFilter, ClientOid, ClientProtocol,
            ClientQuery, ClientRepository, ClientRepositoryError, ClientSecretResult,
            ClientStateTransaction, CreateClientSecretTransaction, CreateClientTransaction,
            LoginRotationPolicy, LoginRuntimeConfig, OpenIdConnectClient,
            OpenIdConnectClientMetadata, OpenIdConnectClientRegistration,
            RevokeClientCredentialTransaction, UpdateClientTransaction,
        },
        key::DataProtectionError,
        pagination::Page,
        user::UserOid,
    };
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::{
        super::{
            ClientStateCommand, CreateClientCommand, UpdateClientCommand,
            public_key::{ClientPublicKeyReader, PublicKeyError, ReadPublicKey},
        },
        ClientManagementService,
    };
    use crate::{
        data_protection::DataProtector, error::AppError, setting::runtime::RefreshableSetting,
    };

    struct StubClientRepo {
        record: OpenIdConnectClient,
    }

    #[async_trait]
    impl ClientRepository for StubClientRepo {
        async fn find_by_oid(
            &self,
            _oid: ClientOid,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
            Ok(Some(self.record.clone()))
        }

        async fn find_frontchannel_logout_clients_by_session_oid(
            &self,
            _session_oid: SessionOid,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
            unreachable!()
        }

        async fn find_backchannel_logout_clients_by_session_oid(
            &self,
            _session_oid: SessionOid,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
            unreachable!()
        }

        async fn register(
            &self,
            _registration: OpenIdConnectClientRegistration,
        ) -> Result<ClientOid, ClientRepositoryError> {
            unreachable!()
        }

        async fn update_registration(
            &self,
            _registration: OpenIdConnectClientRegistration,
            _token: &str,
            _current_secret: Option<identity_domain::client::ClientCredentialOid>,
        ) -> Result<(), ClientRepositoryError> {
            unreachable!()
        }

        async fn find_by_registration_access_token(
            &self,
            _client_oid: ClientOid,
            _token: &str,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
            unreachable!()
        }

        async fn delete_registration_by_oid(
            &self,
            _client_oid: ClientOid,
        ) -> Result<(), ClientRepositoryError> {
            unreachable!()
        }

        async fn count_clients(&self, _filter: ClientFilter) -> Result<u64, ClientRepositoryError> {
            Ok(1)
        }

        async fn list_clients(
            &self,
            _query: ClientQuery,
        ) -> Result<Page<OpenIdConnectClient>, ClientRepositoryError> {
            unreachable!()
        }

        async fn find_client(
            &self,
            _oid: ClientOid,
        ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
            Ok(Some(self.record.clone()))
        }

        async fn find_clients(
            &self,
            _oids: Vec<ClientOid>,
        ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
            Ok(vec![self.record.clone()])
        }

        async fn create_client(
            &self,
            _command: CreateClientTransaction,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
            Ok(self.record.clone())
        }

        async fn update_client(
            &self,
            _command: UpdateClientTransaction,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
            Ok(self.record.clone())
        }

        async fn set_client_enabled(
            &self,
            _command: ClientStateTransaction,
            _enabled: bool,
        ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
            Ok(self.record.clone())
        }

        async fn delete_client(
            &self,
            _command: ClientStateTransaction,
        ) -> Result<ClientOid, ClientRepositoryError> {
            Ok(self.record.client().oid)
        }

        async fn login_runtime_config(
            &self,
            _client_oid: ClientOid,
            _now: Timestamp,
        ) -> Result<
            Option<identity_domain::secret::Stored<LoginRuntimeConfig>>,
            ClientRepositoryError,
        > {
            unreachable!()
        }

        async fn rotate_builtin_if_due(
            &self,
            _now: Timestamp,
            _policy: &LoginRotationPolicy,
            _issue: &identity_domain::client::IssueClientSecret,
        ) -> Result<u64, ClientRepositoryError> {
            unreachable!()
        }
    }

    #[async_trait]
    impl ClientCredentialRepository for StubClientRepo {
        async fn find_active_by_client_oid_and_type(
            &self,
            _client_oid: ClientOid,
            _kind: ClientCredentialType,
        ) -> Result<Vec<ClientCredentialRecord>, ClientRepositoryError> {
            Ok(vec![])
        }

        async fn record_authentication_failure(
            &self,
            _client_oid: ClientOid,
        ) -> Result<(), ClientRepositoryError> {
            Ok(())
        }

        async fn list_summaries(
            &self,
            _client_oid: ClientOid,
        ) -> Result<Vec<ClientCredentialSummary>, ClientRepositoryError> {
            Ok(vec![])
        }

        async fn create_secret(
            &self,
            _command: CreateClientSecretTransaction,
        ) -> Result<ClientSecretResult, ClientRepositoryError> {
            unreachable!()
        }

        async fn add_credential(
            &self,
            _command: AddClientCredentialTransaction,
        ) -> Result<ClientCredentialResult, ClientRepositoryError> {
            unreachable!()
        }

        async fn revoke_credential(
            &self,
            _command: RevokeClientCredentialTransaction,
        ) -> Result<ClientCredentialRevokeResult, ClientRepositoryError> {
            unreachable!()
        }
    }

    struct StubDataProtector;

    #[async_trait]
    impl DataProtector for StubDataProtector {
        async fn protect(
            &self,
            _purpose: &str,
            _plaintext: &[u8],
        ) -> Result<String, DataProtectionError> {
            Ok("protected".to_owned())
        }

        async fn unprotect(
            &self,
            _purpose: &str,
            _token: &str,
        ) -> Result<Vec<u8>, DataProtectionError> {
            Ok(vec![])
        }
    }

    struct StubPublicKeyReader;

    impl ClientPublicKeyReader for StubPublicKeyReader {
        fn read(&self, _input: &str) -> Result<ReadPublicKey, PublicKeyError> {
            Err(PublicKeyError::Unusable)
        }
    }

    struct CountingCorsRefresher(AtomicUsize);

    #[async_trait]
    impl RefreshableSetting for CountingCorsRefresher {
        fn key(&self) -> &'static str {
            "openid_connect.cors_origins"
        }

        async fn refresh_value(&self) -> Result<(), AppError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let protocol = settings(
        vec![(
            OpenIdConnectClientPlatformType::Web,
            &["https://app.example.com/cb"],
        )],
        &[GrantType::AuthorizationCode],
        TokenEndpointAuthMethod::ClientSecretBasic,
    );
    let client_oid = ClientOid::generate();
    let version = Uuid::new_v4();
    let mut metadata = OpenIdConnectClientMetadata::default();
    metadata.settings.cors_enabled = protocol.cors_enabled;
    metadata.token_endpoint_auth_methods = Some(protocol.token_endpoint_auth_methods.clone());
    metadata.grant_types = Some(protocol.grant_types.clone());
    let record = OpenIdConnectClient::new(
        Client {
            oid: client_oid,
            protocol: ClientProtocol::OpenIdConnect,
            name: "Orders".to_owned(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version,
            created_at: Timestamp::now(),
            updated_at: None,
        },
        metadata,
        protocol.platforms.clone(),
        vec![],
    )
    .unwrap()
    .with_cors_origins(vec!["https://app.example.com".to_owned()]);
    let repo = Arc::new(StubClientRepo { record });
    let refresher = Arc::new(CountingCorsRefresher(AtomicUsize::new(0)));
    let service = ClientManagementService::new(
        repo.clone(),
        repo,
        Arc::new(StubDataProtector),
        Arc::new(StubPublicKeyReader),
        crate::secret::testing::test_sealer(),
    )
    .with_cors_origins_refresher(refresher.clone());

    let authority = ManagementAuthority::new(
        ActorContext::for_user(
            UserOid::generate(),
            HumanAuthenticationContext::aal2(Some(Timestamp::now())),
            RequestId::new("req-client-cors-test").unwrap(),
            None,
        ),
        [ManagementScope::ClientsWrite].into_iter().collect(),
        ClientOid::generate(),
    );

    service
        .create_client(
            &authority,
            CreateClientCommand {
                name: "Orders".to_owned(),
                description: String::new(),
                names: vec![],
                descriptions: vec![],
                settings: protocol.clone(),
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 1);

    // Name-only update does not affect CORS origins.
    service
        .update_client(
            &authority,
            UpdateClientCommand {
                client_oid,
                expected_version: version,
                name: Some("Orders Renamed".to_owned()),
                description: None,
                names: None,
                descriptions: None,
                settings: None,
                advanced: None,
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 1);

    service
        .update_client(
            &authority,
            UpdateClientCommand {
                client_oid,
                expected_version: version,
                name: None,
                description: None,
                names: None,
                descriptions: None,
                settings: Some(protocol),
                advanced: None,
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 2);

    service
        .disable_client(
            &authority,
            ClientStateCommand {
                client_oid,
                expected_version: version,
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 3);

    service
        .enable_client(
            &authority,
            ClientStateCommand {
                client_oid,
                expected_version: version,
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 4);

    service
        .delete_client(
            &authority,
            ClientStateCommand {
                client_oid,
                expected_version: version,
                reason: "CORS integration check".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(refresher.0.load(Ordering::SeqCst), 5);
}
