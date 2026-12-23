use std::{collections::BTreeSet, sync::Arc};

use identity_domain::{
    authorization::{ACCOUNT_SELF_SERVICE_SCOPES, STANDARD_OIDC_SCOPES},
    protocol::{API_RESOURCE, scope},
};
use jiff::{SignedDuration, Timestamp};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use super::{
    DynamicClientRegistrationRequest, DynamicClientRegistrationResponse,
    DynamicClientUpdateRequest,
    credential::{client_credentials_from_jwks, client_credentials_from_jwks_uri},
    response::{registration_client_uri, response_from_client},
    token::{generate_client_secret, generate_registration_access_token},
    validation::{
        default_response_types, parse_metadata_value, parse_metadata_values, split_scope,
        validate_algorithms, validate_grant_response_type_consistency, validate_initiate_login_uri,
        validate_redirect_uris, validate_sector_identifier_uri, validate_session_metadata,
    },
};
use crate::{
    application::{
        error::{AppError, codes::registration},
        openid_connect::settings::OpenIdConnectSettings,
        setting::{Setting, runtime::RefreshableSetting},
    },
    client::credential::{open_client_secrets, seal_credential},
    domain::{
        authorization::AuthorityQueryRepository,
        client::{
            Client, ClientCredentialData, ClientCredentialOid, ClientCredentialRepository,
            ClientCredentialSummary, ClientCredentialType, ClientOid, ClientProtocol,
            ClientRepository, ClientRepositoryError, DEFAULT_GRANT_TYPES, GrantType,
            OpenIdConnectClientMetadata, OpenIdConnectClientPlatform,
            OpenIdConnectClientRegistration, OpenIdConnectClientSettings, RegistrationCredential,
        },
        oauth_grant::ResponseType,
        protocol::{ScopeSet, SubjectType, TokenEndpointAuthMethod},
    },
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink},
    openid_connect::remote::{RemoteDocumentFetcher, UnconfiguredRemoteDocumentFetcher},
    secret::SecretSealer,
};

const CLIENT_SECRET_LIFETIME_DAYS: i64 = 365;

/// Scopes a public client may self-declare at registration. API/business and
/// management scopes require a trusted management scope-assignment write.
fn is_publicly_registerable_scope(name: &str) -> bool {
    STANDARD_OIDC_SCOPES.contains(&name) || ACCOUNT_SELF_SERVICE_SCOPES.contains(&name)
}

fn auth_method_uses_client_secret(method: TokenEndpointAuthMethod) -> bool {
    matches!(
        method,
        TokenEndpointAuthMethod::ClientSecretBasic
            | TokenEndpointAuthMethod::ClientSecretPost
            | TokenEndpointAuthMethod::ClientSecretJwt
    )
}

/// Select the credential data to persist for a JWKS registration update.
///
/// A JWKS refresh only updates cache metadata (`last_updated` / `expires_at`).
/// When the `jwks_uri` and the actual key material (`jwks` / `public_keys`) are
/// unchanged, retain the active credential's complete data so the
/// repository's serialized-equality replacement keeps the original credential
/// identity. Any URI or key-material change keeps the newly prepared data.
/// Pure and I/O-free so it can be tested without a network fetch.
pub(super) fn choose_effective_jwks(
    prepared: ClientCredentialData,
    active: Option<&ClientCredentialData>,
) -> ClientCredentialData {
    let Some(ClientCredentialData::ClientJsonWebKeySet {
        jwks_uri: active_uri,
        public_keys: active_public_keys,
        jwks: active_jwks,
        ..
    }) = active
    else {
        return prepared;
    };
    let ClientCredentialData::ClientJsonWebKeySet {
        jwks_uri: prepared_uri,
        public_keys: prepared_public_keys,
        jwks: prepared_jwks,
        ..
    } = &prepared
    else {
        return prepared;
    };
    if prepared_uri == active_uri
        && prepared_public_keys == active_public_keys
        && prepared_jwks == active_jwks
        && let Some(active) = active
    {
        return active.clone();
    }
    prepared
}

pub struct DynamicClientRegistrationService {
    oidc: Setting<OpenIdConnectSettings>,
    repo: Arc<dyn ClientRepository>,
    credential_repo: Arc<dyn ClientCredentialRepository>,
    authority_repo: Arc<dyn AuthorityQueryRepository>,
    sealer: Arc<SecretSealer>,
    remote_fetcher: Arc<dyn RemoteDocumentFetcher>,
    default_skip_consent: bool,
    cors_origins: Option<Arc<dyn RefreshableSetting>>,
    events: Arc<dyn EventSink>,
}

impl DynamicClientRegistrationService {
    #[must_use]
    pub fn new(
        oidc: Setting<OpenIdConnectSettings>,
        repo: Arc<dyn ClientRepository>,
        credential_repo: Arc<dyn ClientCredentialRepository>,
        authority_repo: Arc<dyn AuthorityQueryRepository>,
        sealer: Arc<SecretSealer>,
    ) -> Self {
        Self {
            oidc,
            repo,
            credential_repo,
            authority_repo,
            sealer,
            remote_fetcher: Arc::new(UnconfiguredRemoteDocumentFetcher),
            default_skip_consent: false,
            cors_origins: None,
            events: Arc::new(NoopEventSink),
        }
    }

    #[must_use]
    pub fn with_remote_fetcher(mut self, remote_fetcher: Arc<dyn RemoteDocumentFetcher>) -> Self {
        self.remote_fetcher = remote_fetcher;
        self
    }

    #[must_use]
    pub fn with_default_skip_consent(mut self, default_skip_consent: bool) -> Self {
        self.default_skip_consent = default_skip_consent;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_credential_repository(mut self, repo: Arc<dyn ClientCredentialRepository>) -> Self {
        self.credential_repo = repo;
        self
    }

    /// Attach the key event and audit sink.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_authority_repo(mut self, repo: Arc<dyn AuthorityQueryRepository>) -> Self {
        self.authority_repo = repo;
        self
    }

    #[must_use]
    pub fn with_cors_origins_refresher(
        mut self,
        cors_origins: Arc<dyn RefreshableSetting>,
    ) -> Self {
        self.cors_origins = Some(cors_origins);
        self
    }

    async fn refresh_cors_origins(&self) {
        let Some(cors_origins) = &self.cors_origins else {
            return;
        };
        if let Err(error) = cors_origins.refresh_value().await {
            tracing::warn!(error = %error, "failed to refresh CORS origins after dynamic registration mutation");
        }
    }

    fn enabled(&self) -> bool {
        self.oidc.current().dynamic_registration.enabled
    }

    fn record_client_change(&self, event: &'static str, client_oid: Uuid, outcome: &'static str) {
        self.events.emit(
            BusinessEvent::audit(event)
                .outcome(outcome)
                .attribute("client_oid", EventValue::Text(client_oid.to_string())),
        );
    }

    #[tracing::instrument(skip_all, name = "client.register")]
    pub async fn register(
        &self,
        request: DynamicClientRegistrationRequest,
        issuer: &Url,
    ) -> Result<DynamicClientRegistrationResponse, AppError> {
        let (mut registration, credentials, mut response) =
            self.prepare_registration(request, issuer).await?;
        registration.credentials = self.new_credentials(credentials)?;
        let client_id = self.repo.register(registration).await.map_err(|error| {
            if matches!(
                &error,
                ClientRepositoryError::InvalidMetadataValue { field: "scope", .. }
            ) {
                return registration::error::InvalidClientMetadata.with_source(error);
            }
            registration::error::ClientCreateFailed.with_source(error)
        })?;
        response.client_id = identity_domain::protocol::identifier::client_id(client_id.as_uuid());
        response.registration_client_uri =
            Some(registration_client_uri(issuer, client_id.as_uuid())?);
        self.record_client_change("client.registered", client_id.as_uuid(), "success");
        self.refresh_cors_origins().await;
        Ok(response)
    }

    async fn prepare_registration(
        &self,
        request: DynamicClientRegistrationRequest,
        issuer: &Url,
    ) -> Result<
        (
            OpenIdConnectClientRegistration,
            Vec<ClientCredentialData>,
            DynamicClientRegistrationResponse,
        ),
        AppError,
    > {
        if !self.enabled() {
            return Err(registration::error::DynamicRegistrationDisabled.into_error());
        }
        let response_types = parse_metadata_values::<ResponseType>(
            "response_types",
            request.response_types.as_deref(),
        )?
        .unwrap_or_else(default_response_types);
        let grant_types =
            parse_metadata_values::<GrantType>("grant_types", request.grant_types.as_deref())?
                .unwrap_or_else(|| DEFAULT_GRANT_TYPES.to_vec());
        validate_grant_response_type_consistency(&response_types, &grant_types)?;

        let platform = validate_redirect_uris(&request, &grant_types)?;
        let subject_type = request
            .subject_type
            .as_deref()
            .map(str::parse::<SubjectType>)
            .transpose()
            .map_err(|error| {
                registration::error::UnsupportedSubjectType::new(
                    request.subject_type.as_deref().unwrap_or_default(),
                )
                .with_source(error)
            })?;
        validate_sector_identifier_uri(
            self.remote_fetcher.as_ref(),
            request.sector_identifier_uri.as_ref(),
            &request.redirect_uris,
        )
        .await?;
        validate_initiate_login_uri(request.initiate_login_uri.as_ref())?;
        validate_session_metadata(&request)?;
        let token_auth_method = request
            .token_endpoint_auth_method
            .as_deref()
            .unwrap_or("client_secret_basic")
            .parse::<TokenEndpointAuthMethod>()
            .map_err(registration::error::InvalidClientMetadata::map_source())?;
        if grant_types.contains(&GrantType::ClientCredentials)
            && token_auth_method == TokenEndpointAuthMethod::None
        {
            return Err(registration::error::InvalidClientMetadata.into_error());
        }
        validate_algorithms(&request, &response_types, token_auth_method)?;
        let client_secret =
            auth_method_uses_client_secret(token_auth_method).then(generate_client_secret);
        let client_secret_expires_at = client_secret.as_ref().map(|_| {
            (Timestamp::now() + SignedDuration::from_hours(24 * CLIENT_SECRET_LIFETIME_DAYS))
                .as_second()
        });
        let registration_access_token = generate_registration_access_token();
        let assigned_scopes = self.registerable_scopes(request.scope.as_deref()).await?;
        let client_name = request
            .client_name
            .clone()
            .unwrap_or_else(|| "Dynamic OpenID Connect Client".to_owned());
        let mut credentials = client_credentials_from_jwks(request.jwks.as_ref())?;
        if let Some(credential) = client_credentials_from_jwks_uri(
            self.remote_fetcher.as_ref(),
            request.jwks_uri.as_ref(),
        )
        .await?
        {
            credentials.push(credential);
        }
        if let Some(secret) = client_secret.as_ref() {
            credentials.push(ClientCredentialData::ClientSecret {
                secret: secret.clone(),
            });
        }

        let metadata = client_metadata(
            &request,
            &response_types,
            &grant_types,
            subject_type,
            token_auth_method,
            self.default_skip_consent,
        )?;

        let client = Client {
            oid: ClientOid::generate(),
            protocol: ClientProtocol::OpenIdConnect,
            name: client_name,
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version: Uuid::new_v4(),
            created_at: Timestamp::now(),
            updated_at: None,
        };
        let application_type = platform.to_string();
        let registration = OpenIdConnectClientRegistration {
            client,
            metadata,
            platforms: vec![OpenIdConnectClientPlatform {
                platform,
                redirect_uris: request.redirect_uris.clone(),
            }],
            assigned_scopes: assigned_scopes.clone(),
            credentials: Vec::new(),
            registration_access_token: registration_access_token.clone(),
        };
        let client_id = registration.client.oid;
        let registration_client_uri = registration_client_uri(issuer, client_id.as_uuid())?;
        Ok((
            registration,
            credentials,
            DynamicClientRegistrationResponse {
                client_id: identity_domain::protocol::identifier::client_id(client_id),
                registration_access_token: Some(registration_access_token),
                registration_client_uri: Some(registration_client_uri),
                client_secret,
                client_secret_expires_at,
                redirect_uris: request.redirect_uris,
                response_types: Some(response_types.iter().map(ToString::to_string).collect()),
                grant_types: Some(grant_types.iter().map(ToString::to_string).collect()),
                application_type: Some(application_type),
                contacts: request.contacts,
                client_name: request.client_name,
                logo_uri: request.logo_uri,
                client_uri: request.client_uri,
                policy_uri: request.policy_uri,
                tos_uri: request.tos_uri,
                sector_identifier_uri: request.sector_identifier_uri,
                subject_type: subject_type.map(|value| value.to_string()),
                id_token_signed_response_alg: request.id_token_signed_response_alg,
                id_token_encrypted_response_alg: request.id_token_encrypted_response_alg,
                id_token_encrypted_response_enc: request.id_token_encrypted_response_enc,
                userinfo_signed_response_alg: request.userinfo_signed_response_alg,
                userinfo_encrypted_response_alg: request.userinfo_encrypted_response_alg,
                userinfo_encrypted_response_enc: request.userinfo_encrypted_response_enc,
                request_object_signing_alg: request.request_object_signing_alg,
                request_object_encryption_alg: request.request_object_encryption_alg,
                request_object_encryption_enc: request.request_object_encryption_enc,
                token_endpoint_auth_method: Some(token_auth_method.to_string()),
                token_endpoint_auth_signing_alg: request.token_endpoint_auth_signing_alg,
                jwks: request.jwks,
                jwks_uri: request.jwks_uri,
                default_max_age: request.default_max_age,
                require_auth_time: request.require_auth_time,
                require_pushed_authorization_requests: request
                    .require_pushed_authorization_requests,
                default_acr_values: request.default_acr_values,
                initiate_login_uri: request.initiate_login_uri,
                request_uris: request.request_uris,
                post_logout_redirect_uris: request.post_logout_redirect_uris,
                frontchannel_logout_uri: request.frontchannel_logout_uri,
                frontchannel_logout_session_required: request.frontchannel_logout_session_required,
                backchannel_logout_uri: request.backchannel_logout_uri,
                backchannel_logout_session_required: request.backchannel_logout_session_required,
                scope: (!assigned_scopes.is_empty()).then(|| assigned_scopes.join(" ")),
            },
        ))
    }

    /// The concrete scopes a requested scope assigns, expanded against the
    /// scopes open to public registration.
    async fn registerable_scopes(&self, requested: Option<&str>) -> Result<Vec<String>, AppError> {
        let assigned_scopes = split_scope(requested);
        let raw_scope = assigned_scopes.join(" ");
        ScopeSet::parse(requested.unwrap_or(&raw_scope))
            .map_err(registration::error::InvalidClientMetadata::map_source())?;
        let mut seen = BTreeSet::new();
        let assigned_scopes = assigned_scopes
            .into_iter()
            .filter(|name| seen.insert(name.clone()))
            .collect::<Vec<_>>();
        if assigned_scopes
            .iter()
            .any(|scope| !is_publicly_registerable_scope(scope))
        {
            return Err(registration::error::InvalidClientMetadata.into_error());
        }
        let available = self
            .authority_repo
            .list_scope_names_for_resources(&[API_RESOURCE.to_owned()])
            .await
            .map_err(AppError::internal)?;
        let mut concrete = BTreeSet::new();
        for name in &assigned_scopes {
            let mut found = false;
            for code in &available {
                if is_publicly_registerable_scope(code)
                    && !scope::is_scope_pattern(code)
                    && scope::scope_pattern_matches(name, code)
                {
                    concrete.insert(code.clone());
                    found = true;
                }
            }
            if !found {
                return Err(registration::error::InvalidClientMetadata.into_error());
            }
        }
        Ok(concrete.into_iter().collect())
    }

    /// RFC 7592 replaces metadata; omitted optional fields are cleared.
    #[tracing::instrument(skip_all, name = "client.update")]
    pub async fn update(
        &self,
        client_id: &str,
        registration_access_token: &str,
        request: DynamicClientUpdateRequest,
        issuer: &Url,
    ) -> Result<DynamicClientRegistrationResponse, AppError> {
        let current = self
            .read(client_id, registration_access_token, issuer)
            .await?;
        if request.client_id != current.client_id
            || request.forbidden_fields.keys().any(|field| {
                matches!(
                    field.as_str(),
                    "registration_access_token"
                        | "registration_client_uri"
                        | "client_secret_expires_at"
                        | "client_id_issued_at"
                )
            })
        {
            return Err(registration::error::InvalidClientMetadata.into_error());
        }
        let client_oid = identity_domain::protocol::identifier::parse_client_id(client_id)
            .map_err(|_| registration::error::InvalidRegistrationAccessToken.into_error())?;
        let existing = self
            .repo
            .find_by_registration_access_token(
                ClientOid::from_uuid(client_oid),
                registration_access_token,
            )
            .await
            .map_err(registration::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| registration::error::InvalidRegistrationAccessToken.into_error())?;
        if existing.client().built_in {
            return Err(registration::error::ClientUpdateForbidden.into_error());
        }
        let current_secret = request.client_secret.clone();
        let existing_scopes = existing.assigned_scopes().to_vec();
        let existing_has_client_credentials = existing.allows_grant(GrantType::ClientCredentials);
        let existing_has_api_scopes = existing_scopes
            .iter()
            .any(|scope| !is_publicly_registerable_scope(scope));
        // Public update is metadata-only. Scope grants are trusted management
        // writes, never a client-declared registration field, so the request
        // cannot add or remove delegated API authority.
        let mut metadata = request.metadata;
        metadata.scope = None;
        let (mut registration, mut credentials, mut response) =
            self.prepare_registration(metadata, issuer).await?;
        if !existing_has_client_credentials
            && existing_has_api_scopes
            && registration
                .metadata
                .grant_types
                .as_deref()
                .is_some_and(|grants| grants.contains(&GrantType::ClientCredentials))
        {
            return Err(registration::error::InvalidClientMetadata.into_error());
        }
        // Preserve the exact existing trusted assignments on safe metadata
        // updates. The repository resolves the same canonical scope IDs; the
        // public request is never allowed to re-declare them.
        registration.assigned_scopes = existing_scopes;
        response.scope = (!registration.assigned_scopes.is_empty())
            .then(|| registration.assigned_scopes.join(" "));
        registration.client.oid = ClientOid::from_uuid(client_oid);
        registration.client.created_at = existing.client().created_at;
        registration.client.updated_at = Some(Timestamp::now());
        let require_par = registration
            .metadata
            .settings
            .require_pushed_authorization_requests;
        registration.metadata.settings = existing.metadata().settings.clone();
        registration
            .metadata
            .settings
            .require_pushed_authorization_requests = require_par;
        registration.registration_access_token = registration_access_token.to_owned();

        // A metadata-only update must not replace existing authority. Cached
        // JWKS timestamps are refreshed on an otherwise unchanged fetch, so
        // preserve the original active data when the URI and key material are
        // identical. Only active credentials are read; tombstoned or expired
        // rows never cross the credential repository boundary.
        if credentials.iter().any(|credential| {
            matches!(credential, ClientCredentialData::ClientJsonWebKeySet { .. })
        }) && let Some(active) = self.active_client_jwks(client_oid).await?
            && let Some(index) = credentials.iter().position(|credential| {
                matches!(credential, ClientCredentialData::ClientJsonWebKeySet { .. })
            })
        {
            let prepared = credentials.remove(index);
            let effective = choose_effective_jwks(prepared, Some(&active));
            credentials.insert(index, effective);
        }

        // RFC 7592 replaces metadata; it does not by itself rotate credentials.
        // When the authentication method is unchanged and still uses a shared
        // secret, keep the active secret (and its real expiry) instead of
        // accepting the freshly generated secret from `prepare_registration`:
        // the one presented, otherwise the newest.
        let auth_methods_unchanged = existing.metadata().effective_token_endpoint_auth_methods()
            == registration
                .metadata
                .effective_token_endpoint_auth_methods();
        let desired_auth_method = registration
            .metadata
            .token_endpoint_auth_methods
            .as_deref()
            .and_then(|methods| methods.first())
            .copied();
        // The request's `client_secret`, when present, only proves the client
        // holds one of its active secrets; the repository checks that secret
        // is still active when the update commits.
        let keeps_secret = auth_methods_unchanged
            && desired_auth_method.is_some_and(auth_method_uses_client_secret);
        let active_secrets = if current_secret.is_some() || keeps_secret {
            self.active_client_secrets(client_oid).await?
        } else {
            Vec::new()
        };
        let presented = match current_secret.as_deref() {
            Some(presented) => Some(
                active_secrets
                    .iter()
                    .position(|(_, secret)| {
                        bool::from(ConstantTimeEq::ct_eq(
                            secret.as_bytes(),
                            presented.as_bytes(),
                        ))
                    })
                    .ok_or_else(|| registration::error::InvalidClientMetadata.into_error())?,
            ),
            None => None,
        };
        let verified_secret = presented.map(|index| active_secrets[index].0.oid);

        let kept_secret = if keeps_secret {
            // Without a readable active secret nothing identifies the existing
            // material. Never persist the freshly generated secret as if it
            // were the original authority.
            let (summary, secret) = active_secrets
                .into_iter()
                .nth(presented.unwrap_or(0))
                .ok_or_else(|| registration::error::ClientLookupFailed.into_error())?;
            credentials.retain(|credential| {
                !matches!(credential, ClientCredentialData::ClientSecret { .. })
            });
            response.client_secret = Some(secret);
            response.client_secret_expires_at = Some(
                summary
                    .expires_at
                    .map(|expires_at| expires_at.as_second())
                    .unwrap_or(0),
            );
            Some(summary.oid)
        } else {
            None
        };
        registration.credentials = self.new_credentials(credentials)?;
        registration
            .credentials
            .extend(kept_secret.map(RegistrationCredential::Keep));
        if !auth_methods_unchanged {
            registration.metadata.settings.allow_public_client_flow =
                desired_auth_method == Some(TokenEndpointAuthMethod::None);
        }

        self.repo
            .update_registration(registration, registration_access_token, verified_secret)
            .await
            .map_err(|error| match error {
                ClientRepositoryError::InvalidMetadataValue { .. } => {
                    registration::error::InvalidClientMetadata.into_error()
                }
                ClientRepositoryError::NotFound(_) => {
                    registration::error::InvalidRegistrationAccessToken.into_error()
                }
                _ => registration::error::ClientUpdateFailed.with_source(error),
            })?;
        response.client_id = identity_domain::protocol::identifier::client_id(client_oid);
        response.registration_client_uri = Some(registration_client_uri(issuer, client_oid)?);
        response.registration_access_token = Some(registration_access_token.to_owned());
        self.record_client_change("client.updated", client_oid, "success");
        self.refresh_cors_origins().await;
        Ok(response)
    }

    async fn active_client_jwks(
        &self,
        client_oid: Uuid,
    ) -> Result<Option<ClientCredentialData>, AppError> {
        let credentials = self
            .credential_repo
            .find_active_by_client_oid_and_type(
                ClientOid::from_uuid(client_oid),
                ClientCredentialType::ClientJsonWebKeySet,
            )
            .await
            .map_err(registration::error::ClientLookupFailed::map_source())?;
        Ok(credentials
            .into_iter()
            .find_map(|credential| match credential.data {
                ClientCredentialData::ClientJsonWebKeySet {
                    jwks_uri,
                    last_updated,
                    expires_at,
                    public_keys,
                    jwks,
                } => Some(ClientCredentialData::ClientJsonWebKeySet {
                    jwks_uri,
                    last_updated,
                    expires_at,
                    public_keys,
                    jwks,
                }),
                _ => None,
            }))
    }

    /// The client's active secrets, opened, newest first.
    async fn active_client_secrets(
        &self,
        client_oid: Uuid,
    ) -> Result<Vec<(ClientCredentialSummary, String)>, AppError> {
        let credentials = self
            .credential_repo
            .find_active_by_client_oid_and_type(
                ClientOid::from_uuid(client_oid),
                ClientCredentialType::ClientSecret,
            )
            .await
            .map_err(registration::error::ClientLookupFailed::map_source())?;
        Ok(open_client_secrets(&self.sealer, credentials))
    }

    /// Each credential a registration adds, sealed under a new OID.
    fn new_credentials(
        &self,
        credentials: Vec<ClientCredentialData>,
    ) -> Result<Vec<RegistrationCredential>, AppError> {
        credentials
            .into_iter()
            .map(|data| {
                seal_credential(&self.sealer, ClientCredentialOid::generate(), data)
                    .map(|credential| RegistrationCredential::New(Box::new(credential)))
                    .map_err(AppError::internal)
            })
            .collect()
    }

    pub async fn read(
        &self,
        client_id: &str,
        registration_access_token: &str,
        issuer: &Url,
    ) -> Result<DynamicClientRegistrationResponse, AppError> {
        if !self.enabled() {
            return Err(registration::error::DynamicRegistrationDisabled.into_error());
        }

        let client_oid = identity_domain::protocol::identifier::parse_client_id(client_id)
            .map_err(|_| registration::error::InvalidRegistrationAccessToken.into_error())?;
        let client = self
            .repo
            .find_by_registration_access_token(
                ClientOid::from_uuid(client_oid),
                registration_access_token,
            )
            .await
            .map_err(registration::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| registration::error::InvalidRegistrationAccessToken.into_error())?;

        response_from_client(&client, Some(registration_access_token.to_owned()), issuer)
    }

    #[tracing::instrument(skip_all, name = "client.delete")]
    pub async fn delete(
        &self,
        client_id: &str,
        registration_access_token: &str,
    ) -> Result<(), AppError> {
        if !self.enabled() {
            return Err(registration::error::DynamicRegistrationDisabled.into_error());
        }

        let client_oid = identity_domain::protocol::identifier::parse_client_id(client_id)
            .map_err(|_| registration::error::InvalidRegistrationAccessToken.into_error())?;
        let client = self
            .repo
            .find_by_registration_access_token(
                ClientOid::from_uuid(client_oid),
                registration_access_token,
            )
            .await
            .map_err(registration::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| registration::error::InvalidRegistrationAccessToken.into_error())?;

        if client.client().built_in {
            return Err(registration::error::BuiltInClientCannotBeDeleted.into_error());
        }

        let client_oid = client.client().oid;
        self.repo
            .delete_registration_by_oid(client_oid)
            .await
            .map_err(registration::error::ClientDeleteFailed::map_source())?;
        self.record_client_change("client.deleted", client_oid.as_uuid(), "success");
        self.refresh_cors_origins().await;

        Ok(())
    }
}

fn client_metadata(
    request: &DynamicClientRegistrationRequest,
    response_types: &[ResponseType],
    grant_types: &[GrantType],
    subject_type: Option<SubjectType>,
    token_auth_method: TokenEndpointAuthMethod,
    skip_consent: bool,
) -> Result<OpenIdConnectClientMetadata, AppError> {
    Ok(OpenIdConnectClientMetadata {
        post_logout_redirect_uris: request.post_logout_redirect_uris.clone(),
        frontchannel_logout_uri: request.frontchannel_logout_uri.clone(),
        frontchannel_logout_session_required: request.frontchannel_logout_session_required,
        backchannel_logout_uri: request.backchannel_logout_uri.clone(),
        backchannel_logout_session_required: request.backchannel_logout_session_required,
        response_types: Some(response_types.to_vec()),
        grant_types: Some(grant_types.to_vec()),
        contacts: request.contacts.clone(),
        logo_uri: request.logo_uri.clone(),
        client_uri: request.client_uri.clone(),
        policy_uri: request.policy_uri.clone(),
        tos_uri: request.tos_uri.clone(),
        sector_identifier_uri: request.sector_identifier_uri.clone(),
        subject_type,
        id_token_signed_response_algs: parse_metadata_value(
            "id_token_signed_response_alg",
            request.id_token_signed_response_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        id_token_encrypted_response_algs: parse_metadata_value(
            "id_token_encrypted_response_alg",
            request.id_token_encrypted_response_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        id_token_encrypted_response_encs: parse_metadata_value(
            "id_token_encrypted_response_enc",
            request.id_token_encrypted_response_enc.as_deref(),
        )?
        .map(|value| vec![value]),
        userinfo_signed_response_algs: parse_metadata_value(
            "userinfo_signed_response_alg",
            request.userinfo_signed_response_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        userinfo_encrypted_response_algs: parse_metadata_value(
            "userinfo_encrypted_response_alg",
            request.userinfo_encrypted_response_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        userinfo_encrypted_response_encs: parse_metadata_value(
            "userinfo_encrypted_response_enc",
            request.userinfo_encrypted_response_enc.as_deref(),
        )?
        .map(|value| vec![value]),
        request_object_signing_algs: parse_metadata_value(
            "request_object_signing_alg",
            request.request_object_signing_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        request_object_encryption_algs: parse_metadata_value(
            "request_object_encryption_alg",
            request.request_object_encryption_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        request_object_encryption_encs: parse_metadata_value(
            "request_object_encryption_enc",
            request.request_object_encryption_enc.as_deref(),
        )?
        .map(|value| vec![value]),
        token_endpoint_auth_methods: Some(vec![token_auth_method]),
        token_endpoint_auth_signing_algs: parse_metadata_value(
            "token_endpoint_auth_signing_alg",
            request.token_endpoint_auth_signing_alg.as_deref(),
        )?
        .map(|value| vec![value]),
        default_max_age: request.default_max_age,
        require_auth_time: request.require_auth_time,
        default_acr_values: parse_metadata_values(
            "default_acr_values",
            request.default_acr_values.as_deref(),
        )?,
        initiate_login_uri: request.initiate_login_uri.clone(),
        request_uris: request.request_uris.clone(),
        settings: OpenIdConnectClientSettings {
            require_pushed_authorization_requests: request
                .require_pushed_authorization_requests
                .unwrap_or(false),
            skip_consent,
            allow_public_client_flow: token_auth_method == TokenEndpointAuthMethod::None,
            oauth_version: Default::default(),
            access_token_format: None,
            // Dynamic registration has no parameter for it; the ID Token choice applies.
            access_token_signed_response_algs: Vec::new(),
            cors_enabled: false,
            include_scoped_claims_in_id_token: false,
            include_scoped_claims_in_access_token: false,
        },
    })
}
