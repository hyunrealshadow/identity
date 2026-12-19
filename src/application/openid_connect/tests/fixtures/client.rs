use identity_domain::{
    client::{Client, ClientOid, ClientProtocol, ClientRepository, ClientRepositoryError},
    client::{
        GrantType, OpenIdConnectClient, OpenIdConnectClientMetadata, OpenIdConnectClientPlatform,
        OpenIdConnectClientPlatformType, OpenIdConnectClientSettings,
    },
    protocol::TokenEndpointAuthMethod,
};
use jiff::Timestamp;
use url::Url;
use uuid::Uuid;

pub(in crate::openid_connect) fn test_client(oid: ClientOid) -> Client {
    Client {
        oid,
        protocol: ClientProtocol::OpenIdConnect,
        name: "Example RP".to_string(),
        names: vec![],
        descriptions: vec![],
        description: None,
        built_in: false,
        enabled: true,
        version: Uuid::nil(),
        created_at: Timestamp::now(),
        updated_at: None,
    }
}

pub(in crate::openid_connect) fn test_metadata(
    request_uris: Option<Vec<Url>>,
    token_endpoint_auth_method: Option<&str>,
) -> OpenIdConnectClientMetadata {
    OpenIdConnectClientMetadata {
        post_logout_redirect_uris: None,
        frontchannel_logout_uri: None,
        frontchannel_logout_session_required: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: None,
        response_types: None,
        grant_types: Some(vec![
            GrantType::AuthorizationCode,
            GrantType::Implicit,
            GrantType::RefreshToken,
        ]),
        contacts: None,
        logo_uri: None,
        client_uri: None,
        policy_uri: None,
        tos_uri: None,
        sector_identifier_uri: None,
        subject_type: None,
        id_token_signed_response_algs: None,
        id_token_encrypted_response_algs: None,
        id_token_encrypted_response_encs: None,
        userinfo_signed_response_algs: None,
        userinfo_encrypted_response_algs: None,
        userinfo_encrypted_response_encs: None,
        request_object_signing_algs: None,
        request_object_encryption_algs: None,
        request_object_encryption_encs: None,
        token_endpoint_auth_methods: token_endpoint_auth_method
            .map(|value| vec![value.parse().unwrap()]),
        token_endpoint_auth_signing_algs: None,
        default_max_age: None,
        require_auth_time: None,
        default_acr_values: None,
        initiate_login_uri: None,
        request_uris,
        settings: OpenIdConnectClientSettings {
            require_pushed_authorization_requests: false,
            allow_public_client_flow: token_endpoint_auth_method == Some("none"),
            ..OpenIdConnectClientSettings::default()
        },
    }
}

pub(in crate::openid_connect) fn test_platforms() -> Vec<OpenIdConnectClientPlatform> {
    vec![OpenIdConnectClientPlatform {
        platform: OpenIdConnectClientPlatformType::Web,
        redirect_uris: vec!["https://client.example.com/callback".to_owned()],
    }]
}

pub(in crate::openid_connect) fn test_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
        "offline_access".to_string(),
    ]
}

macro_rules! impl_lookup_client_repository {
    ($ty:ty, |$self:ident, $oid:ident| $body:expr) => {
        #[async_trait::async_trait]
        impl identity_domain::client::ClientRepository for $ty {
            async fn find_by_oid(
                &$self,
                $oid: identity_domain::client::ClientOid,
            ) -> Result<
                Option<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                $body
            }

            async fn find_frontchannel_logout_clients_by_session_oid(
                &self,
                _session_oid: identity_domain::authentication::SessionOid,
            ) -> Result<
                Vec<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn find_backchannel_logout_clients_by_session_oid(
                &self,
                _session_oid: identity_domain::authentication::SessionOid,
            ) -> Result<
                Vec<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn register(
                &self,
                _registration: identity_domain::client::OpenIdConnectClientRegistration,
            ) -> Result<
                identity_domain::client::ClientOid,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn update_registration(
                &self,
                _registration: identity_domain::client::OpenIdConnectClientRegistration,
                _token: &str,
                _current_secret: Option<identity_domain::client::ClientCredentialOid>,
            ) -> Result<(), identity_domain::client::ClientRepositoryError> {
                unimplemented!()
            }

            async fn find_by_registration_access_token(
                &self,
                _client_oid: identity_domain::client::ClientOid,
                _token: &str,
            ) -> Result<
                Option<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn delete_registration_by_oid(
                &self,
                _client_oid: identity_domain::client::ClientOid,
            ) -> Result<(), identity_domain::client::ClientRepositoryError> {
                unimplemented!()
            }

            async fn count_clients(
                &self,
                _filter: identity_domain::client::ClientFilter,
            ) -> Result<u64, identity_domain::client::ClientRepositoryError> {
                unimplemented!()
            }

            async fn list_clients(
                &self,
                _query: identity_domain::client::ClientQuery,
            ) -> Result<
                identity_domain::pagination::Page<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn find_client(
                &self,
                _oid: identity_domain::client::ClientOid,
            ) -> Result<
                Option<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn find_clients(
                &self,
                _oids: Vec<identity_domain::client::ClientOid>,
            ) -> Result<
                Vec<identity_domain::client::OpenIdConnectClient>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn create_client(
                &self,
                _command: identity_domain::client::CreateClientTransaction,
            ) -> Result<
                identity_domain::client::OpenIdConnectClient,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn update_client(
                &self,
                _command: identity_domain::client::UpdateClientTransaction,
            ) -> Result<
                identity_domain::client::OpenIdConnectClient,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn set_client_enabled(
                &self,
                _command: identity_domain::client::ClientStateTransaction,
                _enabled: bool,
            ) -> Result<
                identity_domain::client::OpenIdConnectClient,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn delete_client(
                &self,
                _command: identity_domain::client::ClientStateTransaction,
            ) -> Result<
                identity_domain::client::ClientOid,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn login_runtime_config(
                &self,
                _client_oid: identity_domain::client::ClientOid,
                _now: jiff::Timestamp,
            ) -> Result<
                Option<identity_domain::secret::Stored<identity_domain::client::LoginRuntimeConfig>>,
                identity_domain::client::ClientRepositoryError,
            > {
                unimplemented!()
            }

            async fn rotate_builtin_if_due(
                &self,
                _now: jiff::Timestamp,
                _policy: &identity_domain::client::LoginRotationPolicy,
                _issue: &identity_domain::client::IssueClientSecret,
            ) -> Result<u64, identity_domain::client::ClientRepositoryError> {
                unimplemented!()
            }
        }
    };
}
pub(in crate::openid_connect) use impl_lookup_client_repository;

/// Client settings and registered authentication methods varied independently.
pub(in crate::openid_connect) struct ConfiguredClientRepository {
    pub settings: OpenIdConnectClientSettings,
    pub methods: Vec<TokenEndpointAuthMethod>,
}

#[async_trait::async_trait]
impl ClientRepository for ConfiguredClientRepository {
    async fn find_by_oid(
        &self,
        oid: ClientOid,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        let mut metadata = test_metadata(None, None);
        metadata.settings = self.settings.clone();
        metadata.token_endpoint_auth_methods = Some(self.methods.clone());
        Ok(Some(
            OpenIdConnectClient::new(test_client(oid), metadata, test_platforms(), test_scopes())
                .unwrap(),
        ))
    }

    async fn find_frontchannel_logout_clients_by_session_oid(
        &self,
        _session_oid: identity_domain::authentication::SessionOid,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn find_backchannel_logout_clients_by_session_oid(
        &self,
        _session_oid: identity_domain::authentication::SessionOid,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn register(
        &self,
        _registration: identity_domain::client::OpenIdConnectClientRegistration,
    ) -> Result<ClientOid, ClientRepositoryError> {
        unimplemented!()
    }

    async fn update_registration(
        &self,
        _registration: identity_domain::client::OpenIdConnectClientRegistration,
        _token: &str,
        _current_secret: Option<identity_domain::client::ClientCredentialOid>,
    ) -> Result<(), ClientRepositoryError> {
        unimplemented!()
    }

    async fn find_by_registration_access_token(
        &self,
        _client_oid: ClientOid,
        _token: &str,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn delete_registration_by_oid(
        &self,
        _client_oid: ClientOid,
    ) -> Result<(), ClientRepositoryError> {
        unimplemented!()
    }

    async fn count_clients(
        &self,
        _filter: identity_domain::client::ClientFilter,
    ) -> Result<u64, ClientRepositoryError> {
        unimplemented!()
    }

    async fn list_clients(
        &self,
        _query: identity_domain::client::ClientQuery,
    ) -> Result<identity_domain::pagination::Page<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn find_client(
        &self,
        _oid: ClientOid,
    ) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn find_clients(
        &self,
        _oids: Vec<ClientOid>,
    ) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
        unimplemented!()
    }

    async fn create_client(
        &self,
        _command: identity_domain::client::CreateClientTransaction,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        unimplemented!()
    }

    async fn update_client(
        &self,
        _command: identity_domain::client::UpdateClientTransaction,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        unimplemented!()
    }

    async fn set_client_enabled(
        &self,
        _command: identity_domain::client::ClientStateTransaction,
        _enabled: bool,
    ) -> Result<OpenIdConnectClient, ClientRepositoryError> {
        unimplemented!()
    }

    async fn delete_client(
        &self,
        _command: identity_domain::client::ClientStateTransaction,
    ) -> Result<ClientOid, ClientRepositoryError> {
        unimplemented!()
    }

    async fn login_runtime_config(
        &self,
        _client_oid: ClientOid,
        _now: Timestamp,
    ) -> Result<
        Option<identity_domain::secret::Stored<identity_domain::client::LoginRuntimeConfig>>,
        ClientRepositoryError,
    > {
        unimplemented!()
    }

    async fn rotate_builtin_if_due(
        &self,
        _now: Timestamp,
        _policy: &identity_domain::client::LoginRotationPolicy,
        _issue: &identity_domain::client::IssueClientSecret,
    ) -> Result<u64, ClientRepositoryError> {
        unimplemented!()
    }
}
