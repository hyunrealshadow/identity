//! Provider composition, scope policies, and public discovery interface.

pub(crate) use discovery::normalize_issuer;

use crate::{
    error::{AppError, codes::common},
    setting::{
        AppSettings, InstallationSettings, OpenIdConnectSettings, PushedAuthorizationSettings,
        SessionSettings, Setting,
    },
};
use identity_domain::{
    authorization::{catalog, catalog::ManagementScope},
    client_authorization::AccessTokenPrincipal,
    key::{KeyJwkRepository, repository::KeyRepository},
    openid_connect::{
        API_RESOURCE, OAuthProtocolVersion, OpenIdConnectClient, ScopeSet, is_scope_pattern,
        resource::OAuthResourceRepository, scope_catalog::ScopeCatalogRepository,
        scope_pattern_matches,
    },
    rbac::RbacAuthorizationRepository,
};
use std::{collections::BTreeSet, sync::Arc};

mod capabilities;
mod client_options;
mod discovery;
mod signing;
pub use capabilities::OpenIdProviderCapabilities;
pub use client_options::{ActiveKeyAlgorithms, ClientMetadataOptions};
pub use signing::SigningAlgorithmDetector;
#[cfg(test)]
mod tests;

#[derive(Clone, Default)]
pub struct OpenIdProviderSettings {
    pub app: Setting<AppSettings>,
    pub installation: Setting<InstallationSettings>,
    pub oidc: Setting<OpenIdConnectSettings>,
    pub session: Setting<SessionSettings>,
}

/// Live scope and resource state the provider decides on.
pub struct OpenIdProviderPorts {
    pub resource_repo: Arc<dyn OAuthResourceRepository>,
    pub rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
    pub scope_catalog: Arc<dyn ScopeCatalogRepository>,
}

#[derive(Clone)]
pub struct OpenIdProviderService {
    settings: OpenIdProviderSettings,
    pub(super) capabilities: OpenIdProviderCapabilities,
    pub(super) resource_repo: Arc<dyn OAuthResourceRepository>,
    pub(super) rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository>,
    scope_catalog: Arc<dyn ScopeCatalogRepository>,
    key_repo: Option<Arc<dyn KeyRepository>>,
    key_jwk_repo: Option<Arc<dyn KeyJwkRepository>>,
    signing_algorithm_detector: Option<Arc<dyn SigningAlgorithmDetector>>,
}

impl OpenIdProviderService {
    pub fn new(settings: OpenIdProviderSettings, ports: OpenIdProviderPorts) -> Self {
        Self {
            settings,
            capabilities: OpenIdProviderCapabilities::default(),
            resource_repo: ports.resource_repo,
            rbac_authorization_repo: ports.rbac_authorization_repo,
            scope_catalog: ports.scope_catalog,
            key_repo: None,
            key_jwk_repo: None,
            signing_algorithm_detector: None,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_resource_repo(mut self, repo: Arc<dyn OAuthResourceRepository>) -> Self {
        self.resource_repo = repo;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_rbac_authorization_repository(
        mut self,
        repo: Arc<dyn RbacAuthorizationRepository>,
    ) -> Self {
        self.rbac_authorization_repo = repo;
        self
    }

    /// Whether any target is a business API resource rather than the built-in
    /// first-party GraphQL resource. All non-default resources use canonical
    /// resource-owned scopes.
    pub async fn has_rbac_resource(&self, resources: &[String]) -> Result<bool, AppError> {
        for resource in resources {
            if resource == API_RESOURCE {
                continue;
            }
            let found = self
                .resource_repo
                .find_by_uri(resource)
                .await
                .map_err(common::error::ResourceLookupFailed::map_source())?;
            return match found {
                Some(_) => Ok(true),
                None => Err(common::error::InvalidTarget.into_error()),
            };
        }
        Ok(false)
    }

    /// Exact live client ceiling for one target resource.
    ///
    /// Production repositories return the exact `client_scope` rows belonging
    /// to the resource (plus protocol scopes). A client principal is limited to
    /// rows granted to the client itself. In-memory adapters may return `None`,
    /// in which case the already loaded client assignment is used by unit-level
    /// flows only.
    pub async fn client_scopes_for_resource(
        &self,
        client: &OpenIdConnectClient,
        resource_uri: &str,
        principal: AccessTokenPrincipal,
    ) -> Result<BTreeSet<String>, AppError> {
        if let Some(codes) = self
            .resource_repo
            .client_scope_codes(client.client().oid, resource_uri, principal)
            .await
            .map_err(common::error::ResourceLookupFailed::map_source())?
        {
            return Ok(codes.into_iter().collect());
        }
        Ok(client.assigned_scopes().iter().cloned().collect())
    }

    /// Exact live protocol-scope ceiling for a client when no API resource is
    /// targeted. Falls back to the loaded assignment when the repository keeps no
    /// client rows of its own, as in-memory adapters do.
    pub async fn client_protocol_scopes(
        &self,
        client: &OpenIdConnectClient,
    ) -> Result<BTreeSet<String>, AppError> {
        if let Some(codes) = self
            .resource_repo
            .client_protocol_scope_codes(client.client().oid)
            .await
            .map_err(common::error::ResourceLookupFailed::map_source())?
        {
            return Ok(codes.into_iter().collect());
        }
        Ok(client.assigned_scopes().iter().cloned().collect())
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_scope_catalog(mut self, repo: Arc<dyn ScopeCatalogRepository>) -> Self {
        self.scope_catalog = repo;
        self
    }

    pub async fn validate_scope_names(&self, scope: &str) -> Result<(), AppError> {
        self.resolve_scope(scope).await.map(|_| ())
    }

    pub async fn supported_scopes_for_resources(
        &self,
        resources: &[String],
    ) -> Result<Vec<String>, AppError> {
        self.scope_catalog
            .list_names_for_resources(resources)
            .await
            .map_err(AppError::internal)
    }

    /// Expand selectors only against scopes available to the target resources.
    /// A scope owned by resource B never participates in resource A's wildcard.
    pub async fn resolve_scope_for_resources(
        &self,
        resources: &[String],
        scope: &str,
    ) -> Result<ScopeSet, AppError> {
        ScopeSet::parse(scope).map_err(common::error::InvalidScope::map_source())?;
        let mut supported = self.supported_scopes_for_resources(resources).await?;
        if resources.is_empty() || resources.iter().any(|resource| resource == API_RESOURCE) {
            supported.extend(
                ManagementScope::ALL
                    .into_iter()
                    .map(|item| item.name().to_owned()),
            );
        }
        supported.retain(|name| {
            !is_scope_pattern(name)
                && (!catalog::is_reserved_management_name(name)
                    || ManagementScope::from_name(name).is_some())
        });
        let mut resolved = BTreeSet::new();
        for requested in scope.split(' ').filter(|name| !name.is_empty()) {
            let matches = supported
                .iter()
                .filter(|name| scope_pattern_matches(requested, name));
            let mut found = false;
            for name in matches {
                found = true;
                resolved.insert(name.as_str());
            }
            if !found {
                return Err(common::error::InvalidScope.into_error());
            }
        }
        ScopeSet::parse(&resolved.into_iter().collect::<Vec<_>>().join(" "))
            .map_err(common::error::InvalidScope::map_source())
    }

    /// Expand selectors against the global registered catalog. Callers that know
    /// the target audience should use [`Self::resolve_scope_for_resources`].
    pub async fn resolve_scope(&self, scope: &str) -> Result<ScopeSet, AppError> {
        self.resolve_scope_for_resources(&[], scope).await
    }

    pub fn openid_connect_settings(&self) -> OpenIdConnectSettings {
        self.settings.oidc.value()
    }

    pub fn access_token_ttl_seconds(&self) -> u64 {
        self.openid_connect_settings()
            .tokens
            .access_token_lifetime_seconds
            .max(1) as u64
    }

    pub fn id_token_ttl_seconds(&self) -> u64 {
        self.openid_connect_settings()
            .tokens
            .id_token_lifetime_seconds
            .max(1) as u64
    }

    pub fn session_settings(&self) -> SessionSettings {
        self.settings.session.value()
    }

    pub fn with_key_repo(mut self, key_repo: Arc<dyn KeyRepository>) -> Self {
        self.key_repo = Some(key_repo);
        self
    }

    pub fn with_key_jwk_repo(mut self, key_jwk_repo: Arc<dyn KeyJwkRepository>) -> Self {
        self.key_jwk_repo = Some(key_jwk_repo);
        self
    }

    pub fn with_signing_algorithm_detector(
        mut self,
        detector: Arc<dyn SigningAlgorithmDetector>,
    ) -> Self {
        self.signing_algorithm_detector = Some(detector);
        self
    }

    /// Explicit client configuration takes precedence over the live global default.
    pub fn oauth_version(&self, client: &OpenIdConnectClient) -> OAuthProtocolVersion {
        client
            .metadata()
            .settings
            .oauth_version
            .unwrap_or_else(|| self.settings.oidc.current().oauth_version)
    }

    pub fn pushed_authorization_settings(&self) -> PushedAuthorizationSettings {
        self.settings.oidc.current().pushed_authorization
    }
}
