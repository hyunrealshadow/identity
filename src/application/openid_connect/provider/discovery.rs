use super::OpenIdProviderService;
use crate::{
    error::{AppError, codes::provider},
    install::settings::InstallationSettings,
};
use identity_domain::{client::ClientOid, protocol::OpenIdProviderMetadata};
use url::Url;

impl OpenIdProviderService {
    pub fn issuer(&self) -> Result<Url, AppError> {
        normalize_issuer(
            &self.settings.installation.current(),
            self.settings.app.current().domain.as_deref(),
        )
    }

    /// The address of the built-in application `client_oid` stands for.
    /// Nobody registers a home page for these, but the instance knows it.
    #[must_use]
    pub fn built_in_application_uri(&self, client_oid: ClientOid) -> Option<Url> {
        let app = self.settings.app.current();
        let client_oid = Some(client_oid.as_uuid());
        let address = if client_oid == app.console_client_id {
            app.console_domain.as_deref()
        } else if client_oid == app.login_client_id {
            app.login_domain.as_deref()
        } else {
            None
        };
        address.and_then(|address| Url::parse(address).ok())
    }

    /// The discovery documents this provider publishes at the issuer root.
    pub fn well_known_urls(&self) -> Result<(Url, Url), AppError> {
        let issuer = self.issuer()?;
        Ok((
            endpoint_url(&issuer, "/.well-known/openid-configuration")?,
            endpoint_url(&issuer, "/.well-known/oauth-authorization-server")?,
        ))
    }

    pub async fn discovery_metadata(&self) -> Result<OpenIdProviderMetadata, AppError> {
        let issuer = self.issuer()?;

        let id_token_algos = self.compute_id_token_signing_algos().await?;
        // Request objects can be encrypted only to an active encryption key.
        let request_object_encryption_algos =
            self.compute_request_object_encryption_algos().await?;
        let request_object_encryption_encs = if request_object_encryption_algos.is_empty() {
            Vec::new()
        } else {
            to_string_values(
                &self
                    .capabilities
                    .request_object_encryption_enc_values_supported,
            )
        };

        Ok(OpenIdProviderMetadata {
            issuer: issuer.clone(),
            authorization_endpoint: endpoint_url(&issuer, "/oauth2/authorize")?,
            token_endpoint: Some(endpoint_url(&issuer, "/oauth2/token")?),
            pushed_authorization_request_endpoint: Some(endpoint_url(&issuer, "/oauth2/par")?),
            require_pushed_authorization_requests: self
                .pushed_authorization_settings()
                .require_pushed_authorization_requests,
            revocation_endpoint: endpoint_url(&issuer, "/oauth2/revoke")?,
            introspection_endpoint: endpoint_url(&issuer, "/oauth2/introspect")?,
            introspection_endpoint_auth_methods_supported: to_string_values(
                &self.capabilities.token_endpoint_auth_methods_supported,
            )
            .into_iter()
            .filter(|method| method != "none")
            .collect(),
            introspection_endpoint_auth_signing_alg_values_supported: to_string_values(
                &self
                    .capabilities
                    .token_endpoint_auth_signing_alg_values_supported,
            ),
            revocation_endpoint_auth_methods_supported: to_string_values(
                &self.capabilities.token_endpoint_auth_methods_supported,
            ),
            revocation_endpoint_auth_signing_alg_values_supported: to_string_values(
                &self
                    .capabilities
                    .token_endpoint_auth_signing_alg_values_supported,
            ),
            userinfo_endpoint: Some(endpoint_url(&issuer, "/openid/userinfo")?),
            device_authorization_endpoint: Some(endpoint_url(&issuer, "/oauth2/device")?),
            jwks_uri: endpoint_url(&issuer, "/.well-known/keys")?,
            registration_endpoint: self.registration_endpoint(&issuer)?,
            scopes_supported: non_empty(self.capabilities.scopes_supported.clone()),
            response_types_supported: to_string_values(&self.capabilities.response_types_supported),
            response_modes_supported: non_empty(to_string_values(
                &self.capabilities.response_modes_supported,
            )),
            grant_types_supported: non_empty(to_string_values(
                &self.capabilities.grant_types_supported,
            )),
            code_challenge_methods_supported: vec!["S256".to_owned()],
            acr_values_supported: non_empty(
                self.capabilities
                    .acr_values_supported
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            subject_types_supported: to_string_values(&self.capabilities.subject_types_supported),
            id_token_signing_alg_values_supported: to_string_values(&id_token_algos),
            id_token_encryption_alg_values_supported: non_empty(to_string_values(
                &self.capabilities.id_token_encryption_alg_values_supported,
            )),
            id_token_encryption_enc_values_supported: non_empty(to_string_values(
                &self.capabilities.id_token_encryption_enc_values_supported,
            )),
            userinfo_signing_alg_values_supported: non_empty(to_string_values(&id_token_algos)),
            userinfo_encryption_alg_values_supported: non_empty(to_string_values(
                &self.capabilities.userinfo_encryption_alg_values_supported,
            )),
            userinfo_encryption_enc_values_supported: non_empty(to_string_values(
                &self.capabilities.userinfo_encryption_enc_values_supported,
            )),
            request_object_signing_alg_values_supported: non_empty(to_string_values(
                &self
                    .capabilities
                    .request_object_signing_alg_values_supported,
            )),
            request_object_encryption_alg_values_supported: non_empty(to_string_values(
                &request_object_encryption_algos,
            )),
            request_object_encryption_enc_values_supported: non_empty(
                request_object_encryption_encs,
            ),
            token_endpoint_auth_methods_supported: non_empty(to_string_values(
                &self.capabilities.token_endpoint_auth_methods_supported,
            )),
            token_endpoint_auth_signing_alg_values_supported: non_empty(to_string_values(
                &self
                    .capabilities
                    .token_endpoint_auth_signing_alg_values_supported,
            )),
            display_values_supported: non_empty(to_string_values(
                &self.capabilities.display_values_supported,
            )),
            claim_types_supported: non_empty(to_string_values(
                &self.capabilities.claim_types_supported,
            )),
            claims_supported: non_empty(self.capabilities.claims_supported.clone()),
            service_documentation: None,
            claims_locales_supported: non_empty(self.capabilities.claims_locales_supported.clone()),
            ui_locales_supported: non_empty(self.capabilities.ui_locales_supported.clone()),
            claims_parameter_supported: self.capabilities.claims_parameter_supported,
            request_parameter_supported: self.capabilities.request_parameter_supported,
            request_uri_parameter_supported: self.capabilities.request_uri_parameter_supported,
            require_request_uri_registration: self.capabilities.require_request_uri_registration,
            op_policy_uri: None,
            op_tos_uri: None,
            end_session_endpoint: Some(endpoint_url(&issuer, "/openid/logout")?),
            check_session_iframe: Some(endpoint_url(&issuer, "/openid/check_session")?),
            frontchannel_logout_supported: Some(true),
            frontchannel_logout_session_supported: Some(true),
            backchannel_logout_supported: Some(true),
            backchannel_logout_session_supported: Some(true),
        })
    }

    fn registration_endpoint(&self, issuer: &Url) -> Result<Option<Url>, AppError> {
        if self.settings.oidc.current().dynamic_registration.enabled {
            endpoint_url(issuer, "/oauth2/register").map(Some)
        } else {
            Ok(None)
        }
    }
}

fn non_empty(values: Vec<String>) -> Option<Vec<String>> {
    (!values.is_empty()).then_some(values)
}

fn to_string_values<T: ToString>(values: &[T]) -> Vec<String> {
    values.iter().map(ToString::to_string).collect()
}

fn endpoint_url(issuer: &Url, path: &str) -> Result<Url, AppError> {
    let base = issuer.as_str().trim_end_matches('/');
    Url::parse(&format!("{base}{path}"))
        .map_err(provider::error::IssuerUrlParseFailed::map_source())
}

pub(crate) fn normalize_issuer(
    installation: &InstallationSettings,
    domain: Option<&str>,
) -> Result<Url, AppError> {
    if !installation.initialized {
        return Err(provider::error::NotInitialized.into_error());
    }

    let raw = domain
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| provider::error::DomainMissing.into_error())?;

    let candidate = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };

    let mut issuer =
        Url::parse(&candidate).map_err(provider::error::IssuerUrlParseFailed::map_source())?;

    if issuer.scheme() != "https" {
        // In conformance/dev mode (feature flag) allow http for local testing.
        #[cfg(not(feature = "oidc-conformance"))]
        return Err(provider::error::IssuerMustUseHttps.into_error());
    }

    if issuer.query().is_some() || issuer.fragment().is_some() {
        return Err(provider::error::IssuerMustNotHaveQueryOrFragment.into_error());
    }

    let normalized_path = issuer.path().trim_end_matches('/').to_owned();
    issuer.set_path(if normalized_path.is_empty() {
        "/"
    } else {
        &normalized_path
    });

    Ok(issuer)
}
