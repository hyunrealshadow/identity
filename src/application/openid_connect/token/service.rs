use crate::{
    error::codes::token,
    observability::NoopEventSink,
    openid_connect::{
        rbac::{LiveScopePorts, ScopeSubject, current_scope},
        signing::OidcTokenCrypto,
    },
};

use super::*;

use identity_domain::authorization::ManagementAuthorityRepository;

pub struct TokenService {
    pub(super) client_authentication: Arc<ClientAuthenticator>,
    pub(super) device_repo: Arc<dyn DeviceAuthorizationRepository>,
    pub(super) client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    pub(super) user_repo: Arc<dyn UserRepository>,
    pub(super) client_repo: Arc<dyn OpenIdConnectClientRepository>,
    pub(super) provider_service: Arc<OpenIdProviderService>,
    pub(super) data_protector: Arc<dyn DataProtector>,
    pub(super) crypto: OidcTokenCrypto,
    pub(super) session_repo: Arc<dyn SessionRepository>,
    pub(super) events: Arc<dyn EventSink>,
    pub(super) management_authority_repo: Arc<dyn ManagementAuthorityRepository>,
    /// Live resource-owned canonical scope state.
    pub(super) rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
}

pub struct TokenServiceDependencies {
    pub client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    pub device_repo: Arc<dyn DeviceAuthorizationRepository>,
    pub key_repo: Arc<dyn KeyRepository>,
    pub key_jwk_repo: Arc<dyn KeyJwkRepository>,
    pub user_repo: Arc<dyn UserRepository>,
    pub client_repo: Arc<dyn OpenIdConnectClientRepository>,
    pub credential_repo: Arc<dyn OpenIdConnectCredentialRepository>,
    pub provider_service: Arc<OpenIdProviderService>,
    pub signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    pub data_protector: Arc<dyn DataProtector>,
    pub session_repo: Arc<dyn SessionRepository>,
    pub management_authority_repo: Arc<dyn ManagementAuthorityRepository>,
    pub rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
}

impl TokenService {
    pub fn new(deps: TokenServiceDependencies) -> Self {
        let client_authentication =
            Arc::new(ClientAuthenticator::new(ClientAuthenticatorDependencies {
                client_repo: Arc::clone(&deps.client_repo),
                credential_repo: Arc::clone(&deps.credential_repo),
                provider_service: Arc::clone(&deps.provider_service),
            }));

        Self {
            client_authentication,
            device_repo: deps.device_repo,
            client_authorization_repo: deps.client_authorization_repo,
            user_repo: deps.user_repo,
            client_repo: deps.client_repo,
            provider_service: deps.provider_service,
            data_protector: deps.data_protector,
            crypto: OidcTokenCrypto::new(
                deps.key_repo,
                deps.key_jwk_repo,
                deps.signing_algorithm_detector,
            )
            .with_credential_repo(deps.credential_repo),
            session_repo: deps.session_repo,
            events: Arc::new(NoopEventSink),
            management_authority_repo: deps.management_authority_repo,
            rbac_authorization_repo: deps.rbac_authorization_repo,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_management_authority_repository(
        mut self,
        repository: Arc<dyn ManagementAuthorityRepository>,
    ) -> Self {
        self.management_authority_repo = repository;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_rbac_authorization_repository(
        mut self,
        repository: Arc<dyn RbacAuthorizationRepository>,
    ) -> Self {
        self.rbac_authorization_repo = repository;
        self
    }

    /// Attach the key event and audit sink. Without an attached sink, business
    /// events are dropped silently, which keeps tests and tools independent
    /// from the observability pipeline.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    #[must_use]
    pub fn with_runtime_key_ring(
        mut self,
        runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    ) -> Self {
        self.crypto = self.crypto.with_runtime_key_ring(runtime_key_ring);
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_session_repo(mut self, session_repo: Arc<dyn SessionRepository>) -> Self {
        self.session_repo = session_repo;
        self
    }

    #[must_use]
    pub fn with_remote_fetcher(
        mut self,
        remote_fetcher: Arc<dyn crate::openid_connect::remote::RemoteDocumentFetcher>,
    ) -> Self {
        self.client_authentication = Arc::new(
            self.client_authentication
                .as_ref()
                .clone()
                .with_remote_fetcher(remote_fetcher),
        );
        self
    }

    /// The part of a user's granted scope that is usable now.
    pub(super) async fn current_user_scope(
        &self,
        client: &OpenIdConnectClient,
        user_oid: &str,
        resources: &[String],
        granted: &ScopeSet,
    ) -> Result<ScopeSet, AppError> {
        let user_oid =
            Uuid::parse_str(user_oid).map_err(token::error::StoredUserOidInvalid::map_source())?;
        current_scope(
            &LiveScopePorts {
                management: &self.management_authority_repo,
                rbac: &self.rbac_authorization_repo,
                provider: &self.provider_service,
            },
            client,
            ScopeSubject::User(UserOid::from_uuid(user_oid)),
            resources,
            granted,
        )
        .await
    }

    pub(super) fn token_lifetimes(&self) -> crate::setting::TokenLifetimeSettings {
        self.provider_service.openid_connect_settings().tokens
    }
}
