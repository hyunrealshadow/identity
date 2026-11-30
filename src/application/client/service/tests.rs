use identity_domain::openid_connect::{
    GrantType, OpenIdConnectClientPlatformType, TokenEndpointAuthMethod,
};

use super::{new_secret, parse_jwks_uri, validate_settings};
use crate::{
    authorization::ManagementAuthority,
    client::model::{ClientPlatform, ClientProtocolSettings, derived_auth_methods},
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
fn issued_secrets_are_random_and_never_debug_printed() {
    let first = new_secret(30);
    let second = new_secret(30);
    assert_ne!(first.plaintext, second.plaintext);
    assert!(first.plaintext.len() >= 43);
    assert!(!format!("{first:?}").contains(&first.plaintext));
}

#[tokio::test]
async fn cors_origins_refresher_runs_for_cors_affecting_client_mutations_only() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use async_trait::async_trait;
    use chrono::Utc;
    use identity_domain::{
        authorization::{
            ActorContext, HumanAuthenticationContext, ManagementScope, PolicyVersion, RequestId,
        },
        client::model::ClientOid,
        data_protection::DataProtectionError,
        user::UserOid,
    };
    use uuid::Uuid;

    use super::{
        super::{
            model::{
                ClientAdvancedSettings, ClientCredentialRecord, ClientCredentialResult,
                ClientCredentialRevokeResult, ClientFilter, ClientRecord, ClientSecretResult,
                ClientStateCommand, CreateClientCommand, UpdateClientCommand,
            },
            public_key::{ClientPublicKeyReader, PublicKeyError, ReadPublicKey},
            repository::{
                AddClientCredentialTransaction, ClientManagementRepository,
                ClientManagementRepositoryError, ClientQuery, ClientStateTransaction,
                CreateClientSecretTransaction, CreateClientTransaction,
                RevokeClientCredentialTransaction, UpdateClientTransaction,
            },
        },
        ClientManagementService,
    };
    use crate::{
        data_protection::DataProtector, error::AppError, pagination::Page,
        setting::runtime::RefreshableSetting,
    };

    struct StubClientRepo {
        record: ClientRecord,
    }

    #[async_trait]
    impl ClientManagementRepository for StubClientRepo {
        async fn count_clients(
            &self,
            _filter: ClientFilter,
        ) -> Result<u64, ClientManagementRepositoryError> {
            Ok(1)
        }

        async fn list_clients(
            &self,
            _query: ClientQuery,
        ) -> Result<Page<ClientRecord>, ClientManagementRepositoryError> {
            unreachable!()
        }

        async fn find_client(
            &self,
            _oid: ClientOid,
        ) -> Result<Option<ClientRecord>, ClientManagementRepositoryError> {
            Ok(Some(self.record.clone()))
        }

        async fn find_clients(
            &self,
            _oids: Vec<ClientOid>,
        ) -> Result<Vec<ClientRecord>, ClientManagementRepositoryError> {
            Ok(vec![self.record.clone()])
        }

        async fn list_client_credentials(
            &self,
            _oid: ClientOid,
        ) -> Result<Vec<ClientCredentialRecord>, ClientManagementRepositoryError> {
            Ok(vec![])
        }

        async fn create_client(
            &self,
            _command: CreateClientTransaction,
        ) -> Result<ClientRecord, ClientManagementRepositoryError> {
            Ok(self.record.clone())
        }

        async fn update_client(
            &self,
            _command: UpdateClientTransaction,
        ) -> Result<ClientRecord, ClientManagementRepositoryError> {
            Ok(self.record.clone())
        }

        async fn set_client_enabled(
            &self,
            _command: ClientStateTransaction,
            _enabled: bool,
        ) -> Result<ClientRecord, ClientManagementRepositoryError> {
            Ok(self.record.clone())
        }

        async fn delete_client(
            &self,
            _command: ClientStateTransaction,
        ) -> Result<ClientOid, ClientManagementRepositoryError> {
            Ok(self.record.oid)
        }

        async fn create_client_secret(
            &self,
            _command: CreateClientSecretTransaction,
        ) -> Result<ClientSecretResult, ClientManagementRepositoryError> {
            unreachable!()
        }

        async fn add_client_credential(
            &self,
            _command: AddClientCredentialTransaction,
        ) -> Result<ClientCredentialResult, ClientManagementRepositoryError> {
            unreachable!()
        }

        async fn revoke_client_credential(
            &self,
            _command: RevokeClientCredentialTransaction,
        ) -> Result<ClientCredentialRevokeResult, ClientManagementRepositoryError> {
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
    let client_oid = Uuid::new_v4();
    let version = Uuid::new_v4();
    let record = ClientRecord {
        oid: client_oid,
        name: "Orders".to_owned(),
        description: String::new(),
        names: vec![],
        descriptions: vec![],
        built_in: false,
        enabled: true,
        settings: protocol.clone(),
        advanced: ClientAdvancedSettings::default(),
        cors_origins: vec!["https://app.example.com".to_owned()],
        version,
        created_at: Utc::now(),
        updated_at: None,
    };
    let refresher = Arc::new(CountingCorsRefresher(AtomicUsize::new(0)));
    let service = ClientManagementService::new(
        Arc::new(StubClientRepo { record }),
        Arc::new(StubDataProtector),
        Arc::new(StubPublicKeyReader),
    )
    .with_cors_origins_refresher(refresher.clone());

    let authority = ManagementAuthority::new(
        ActorContext::for_user(
            UserOid(Uuid::new_v4()),
            HumanAuthenticationContext::aal2(Some(Utc::now())),
            RequestId::new("req-client-cors-test").unwrap(),
            None,
        ),
        [ManagementScope::ClientsWrite].into_iter().collect(),
        None,
        Uuid::new_v4(),
        PolicyVersion(Uuid::new_v4()),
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
