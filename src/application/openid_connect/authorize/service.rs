use crate::{
    domain::auth::repository::SessionRepository, error::codes::authorize,
    key::runtime::RuntimeKeyRingProvider, observability::NoopEventSink,
    openid_connect::signing::OidcTokenCrypto,
};

use super::*;

use identity_domain::authorization::ManagementAuthorityRepository;

#[derive(Clone)]
pub struct AuthorizeService {
    pub(super) scope_catalog: Option<Arc<dyn ScopeCatalogRepository>>,
    pub(super) client_repo: Arc<dyn OpenIdConnectClientRepository>,
    pub(super) credential_repo: Arc<dyn OpenIdConnectCredentialRepository>,
    pub(super) client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    pub(super) login_repo: Arc<dyn LoginRepository>,
    pub(super) user_repo: Arc<dyn UserRepository>,
    pub(super) crypto: OidcTokenCrypto,
    pub(super) provider_service: Arc<OpenIdProviderService>,
    pub(super) remote_fetcher: Arc<dyn RemoteDocumentFetcher>,
    pub(super) data_protector: Arc<dyn DataProtector>,
    pub(super) events: Arc<dyn EventSink>,
    /// Live session validation for approval. Optional only for old unit
    /// factories; production must supply it so an approval cannot mint a code
    /// or front-channel token from a revoked, expired or mismatched session.
    pub(super) session_repo: Option<Arc<dyn SessionRepository>>,
    /// Optional until the P0-A management repository is wired. Management
    /// requests fail closed when this is absent.
    pub(super) management_authority_repo: Option<Arc<dyn ManagementAuthorityRepository>>,
    /// Live resource-owned canonical scope state. Business authorization
    /// requests fail closed when this is absent.
    pub(super) rbac_authorization_repo: Option<Arc<dyn RbacAuthorizationRepository>>,
}

pub struct AuthorizeServiceDependencies {
    pub client_repo: Arc<dyn OpenIdConnectClientRepository>,
    pub credential_repo: Arc<dyn OpenIdConnectCredentialRepository>,
    pub client_authorization_repo: Arc<dyn ClientAuthorizationRepository>,
    pub login_repo: Arc<dyn LoginRepository>,
    pub user_repo: Arc<dyn UserRepository>,
    pub key_repo: Arc<dyn KeyRepository>,
    pub key_jwk_repo: Arc<dyn KeyJwkRepository>,
    pub provider_service: Arc<OpenIdProviderService>,
    pub signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    pub data_protector: Arc<dyn DataProtector>,
    pub remote_fetcher: Arc<dyn RemoteDocumentFetcher>,
}

impl AuthorizeService {
    pub fn issuer(&self) -> Result<Url, AppError> {
        self.provider_service.issuer()
    }

    pub fn new(deps: AuthorizeServiceDependencies) -> Self {
        let crypto = OidcTokenCrypto::new(
            deps.key_repo,
            deps.key_jwk_repo,
            deps.signing_algorithm_detector,
        )
        .with_credential_repo(Arc::clone(&deps.credential_repo));
        Self {
            scope_catalog: None,
            client_repo: deps.client_repo,
            credential_repo: deps.credential_repo,
            client_authorization_repo: deps.client_authorization_repo,
            login_repo: deps.login_repo,
            user_repo: deps.user_repo,
            crypto,
            provider_service: deps.provider_service,
            remote_fetcher: deps.remote_fetcher,
            data_protector: deps.data_protector,
            events: Arc::new(NoopEventSink),
            session_repo: None,
            management_authority_repo: None,
            rbac_authorization_repo: None,
        }
    }

    #[must_use]
    pub fn with_scope_catalog(mut self, repository: Arc<dyn ScopeCatalogRepository>) -> Self {
        self.scope_catalog = Some(repository);
        self
    }

    #[must_use]
    pub fn with_management_authority_repository(
        mut self,
        repository: Arc<dyn ManagementAuthorityRepository>,
    ) -> Self {
        self.management_authority_repo = Some(repository);
        self
    }

    #[must_use]
    pub fn with_rbac_authorization_repository(
        mut self,
        repository: Arc<dyn RbacAuthorizationRepository>,
    ) -> Self {
        self.rbac_authorization_repo = Some(repository);
        self
    }

    pub async fn scope_descriptions(
        &self,
        scope: &ScopeSet,
        resources: &[String],
    ) -> Result<Vec<ScopeDescription>, AppError> {
        let repository = self
            .scope_catalog
            .as_ref()
            .ok_or_else(|| authorize::error::LoadRequestFailed.into_error())?;
        let descriptions = repository
            .find_by_names_for_resources(&scope.names(), resources)
            .await
            .map_err(authorize::error::LoadRequestFailed::map_source())?;
        if scope
            .names()
            .iter()
            .any(|name| !descriptions.iter().any(|item| item.code == *name))
        {
            return Err(authorize::error::ScopeInvalid.into_error());
        }
        Ok(descriptions)
    }

    /// Attach the key event and audit sink.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    #[must_use]
    pub fn with_session_repo(mut self, session_repo: Arc<dyn SessionRepository>) -> Self {
        self.session_repo = Some(session_repo);
        self
    }

    #[must_use]
    pub fn with_runtime_key_ring(mut self, provider: Arc<dyn RuntimeKeyRingProvider>) -> Self {
        self.crypto.runtime_key_ring = Some(provider);
        self
    }
}
