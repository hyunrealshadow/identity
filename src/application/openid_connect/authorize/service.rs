use crate::{
    domain::authentication::repository::SessionRepository, error::codes::authorize,
    key::runtime::RuntimeKeyRingProvider, observability::NoopEventSink,
    openid_connect::signing::OidcTokenCrypto,
};

use super::*;

#[derive(Clone)]
pub struct AuthorizeService {
    pub(super) authority_repo: Arc<dyn AuthorityQueryRepository>,
    pub(super) client_repo: Arc<dyn ClientRepository>,
    pub(super) credential_repo: Arc<dyn ClientCredentialRepository>,
    pub(super) grant_artifact_repo: Arc<dyn GrantArtifactRepository>,
    pub(super) user_consent_repo: Arc<dyn UserConsentRepository>,
    pub(super) login_repo: Arc<dyn LoginRepository>,
    pub(super) user_repo: Arc<dyn UserRepository>,
    pub(super) crypto: OidcTokenCrypto,
    pub(super) provider_service: Arc<OpenIdProviderService>,
    pub(super) remote_fetcher: Arc<dyn RemoteDocumentFetcher>,
    pub(super) data_protector: Arc<dyn DataProtector>,
    pub(super) events: Arc<dyn EventSink>,
    /// Live sessions, so an approval cannot mint a code or front-channel token
    /// from a revoked, expired or mismatched session.
    pub(super) session_repo: Arc<dyn SessionRepository>,
}

pub struct AuthorizeServiceDependencies {
    pub client_repo: Arc<dyn ClientRepository>,
    pub credential_repo: Arc<dyn ClientCredentialRepository>,
    pub grant_artifact_repo: Arc<dyn GrantArtifactRepository>,
    pub user_consent_repo: Arc<dyn UserConsentRepository>,
    pub login_repo: Arc<dyn LoginRepository>,
    pub user_repo: Arc<dyn UserRepository>,
    pub key_repo: Arc<dyn KeyRepository>,
    pub provider_service: Arc<OpenIdProviderService>,
    pub signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    pub data_protector: Arc<dyn DataProtector>,
    pub remote_fetcher: Arc<dyn RemoteDocumentFetcher>,
    pub authority_repo: Arc<dyn AuthorityQueryRepository>,
    pub session_repo: Arc<dyn SessionRepository>,
}

impl AuthorizeService {
    pub fn issuer(&self) -> Result<Url, AppError> {
        self.provider_service.issuer()
    }

    pub fn new(deps: AuthorizeServiceDependencies) -> Self {
        let crypto = OidcTokenCrypto::new(deps.key_repo, deps.signing_algorithm_detector)
            .with_credential_repo(Arc::clone(&deps.credential_repo));
        Self {
            authority_repo: deps.authority_repo,
            client_repo: deps.client_repo,
            credential_repo: deps.credential_repo,
            grant_artifact_repo: deps.grant_artifact_repo,
            user_consent_repo: deps.user_consent_repo,
            login_repo: deps.login_repo,
            user_repo: deps.user_repo,
            crypto,
            provider_service: deps.provider_service,
            remote_fetcher: deps.remote_fetcher,
            data_protector: deps.data_protector,
            events: Arc::new(NoopEventSink),
            session_repo: deps.session_repo,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_authority_query_repository(
        mut self,
        repository: Arc<dyn AuthorityQueryRepository>,
    ) -> Self {
        self.authority_repo = repository;
        self
    }

    pub async fn scope_descriptions(
        &self,
        scope: &ScopeSet,
        resources: &[String],
    ) -> Result<Vec<ScopeDescription>, AppError> {
        let descriptions = self
            .authority_repo
            .find_scope_descriptions_for_resources(&scope.names(), resources)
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

    #[cfg(test)]
    #[must_use]
    pub fn with_session_repo(mut self, session_repo: Arc<dyn SessionRepository>) -> Self {
        self.session_repo = session_repo;
        self
    }

    #[must_use]
    pub fn with_runtime_key_ring(mut self, provider: Arc<dyn RuntimeKeyRingProvider>) -> Self {
        self.crypto.runtime_key_ring = Some(provider);
        self
    }
}
