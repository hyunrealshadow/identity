use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use identity_domain::{
    authentication::AuthenticationContextClass,
    client::ClientCredentialRepository,
    client::OpenIdConnectClient,
    key::{
        JwaSigningAlgorithm, JwkAlgorithm, JwsAlgorithm, KeyData, KeyJwk, KeyWithMaterial,
        repository::{KeyRepository, KeyRepositoryError},
    },
    oauth_grant::ClaimsRequest,
    oauth_grant::{AccessTokenOid, AccessTokenPrincipal},
    protocol::{
        ScopeParseError, ScopeSet,
        claim::{JwtClaimNames, JwtTokenType},
        identifier::{access_token_id, key_id as format_key_id, parse_key_id},
    },
    user::User,
};
use josekit::{jws::JwsHeader, jwt, jwt::JwtPayload};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::task::spawn_blocking;
use url::Url;
use uuid::Uuid;

use crate::{
    key::runtime::RuntimeKeyRingProvider,
    openid_connect::{
        client_encryption::{ClientEncryptionError, encrypt_for_client},
        dto::scoped_standard_claims,
        jose::{asymmetric_signer_from_pem, front_channel_hash},
        provider::SigningAlgorithmDetector,
    },
};

pub(crate) fn find_signing_binding_by_kid<'a>(
    bindings: &'a [KeyJwk],
    kid: &str,
    alg: JwaSigningAlgorithm,
) -> Option<&'a KeyJwk> {
    let parsed_kid = parse_key_id(kid).ok();
    bindings.iter().find(|binding| {
        binding.algorithm == JwkAlgorithm::Signing(alg)
            && (binding.jwk.key_id() == Some(kid) || parsed_kid == Some(Uuid::from(binding.oid)))
    })
}

#[derive(Clone)]
pub(crate) struct OidcTokenCrypto {
    pub key_repo: Arc<dyn KeyRepository>,
    pub credential_repo: Option<Arc<dyn ClientCredentialRepository>>,
    pub signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    pub runtime_key_ring: Option<Arc<dyn RuntimeKeyRingProvider>>,
}

impl OidcTokenCrypto {
    #[must_use]
    pub fn new(
        key_repo: Arc<dyn KeyRepository>,
        signing_algorithm_detector: Arc<dyn SigningAlgorithmDetector>,
    ) -> Self {
        Self {
            key_repo,
            credential_repo: None,
            signing_algorithm_detector,
            runtime_key_ring: None,
        }
    }

    #[must_use]
    pub fn with_credential_repo(
        mut self,
        credential_repo: Arc<dyn ClientCredentialRepository>,
    ) -> Self {
        self.credential_repo = Some(credential_repo);
        self
    }

    #[must_use]
    pub fn with_runtime_key_ring(
        mut self,
        runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    ) -> Self {
        self.runtime_key_ring = Some(runtime_key_ring);
        self
    }

    pub async fn load_default_signing_key(
        &self,
    ) -> Result<(String, String, JwaSigningAlgorithm), SigningKeyLookupError> {
        self.load_asymmetric_signing_key(None).await
    }

    pub async fn load_configured_signing_key(
        &self,
        requested: Option<&[JwsAlgorithm]>,
    ) -> Result<(String, String, JwsAlgorithm), SigningKeyLookupError> {
        let Some(requested) = requested else {
            return self.load_configured_signing_key_single(None).await;
        };
        for algorithm in requested {
            match self
                .load_configured_signing_key_single(Some(*algorithm))
                .await
            {
                Ok(key) => return Ok(key),
                Err(SigningKeyLookupError::NoSigningKey) => {}
                Err(error) => return Err(error),
            }
        }
        Err(SigningKeyLookupError::NoSigningKey)
    }

    async fn load_asymmetric_signing_key(
        &self,
        requested: Option<JwaSigningAlgorithm>,
    ) -> Result<(String, String, JwaSigningAlgorithm), SigningKeyLookupError> {
        if let Some(provider) = &self.runtime_key_ring {
            let ring = provider.current_value();
            if let Some(key) = ring
                .signing_key()
                .filter(|key| requested.is_none_or(|alg| key.algorithm == alg))
            {
                return Ok((
                    key.key_id.clone(),
                    key.private_key_pem.clone(),
                    key.algorithm,
                ));
            }
            if requested.is_none() {
                return Err(SigningKeyLookupError::NoSigningKey);
            }
        }

        let keys = self.key_repo.list_active_asymmetric().await?;
        for key in keys {
            let KeyData::Asymmetric(data) = &key.data else {
                continue;
            };
            let candidates = match requested {
                Some(alg) => {
                    if asymmetric_signer_from_pem(alg.as_str(), data.private_key.as_bytes())
                        .is_err()
                    {
                        continue;
                    }
                    vec![alg]
                }
                None => self.signing_algorithm_detector.detect(&key),
            };
            for alg in candidates {
                if let Some(binding) = self
                    .key_repo
                    .find_active_jwk_by_key_oid_and_algorithm(key.descriptor.oid, alg)
                    .await?
                {
                    return Ok((format_key_id(binding.oid), data.private_key.clone(), alg));
                }
            }
        }
        Err(SigningKeyLookupError::NoSigningKey)
    }

    async fn load_configured_signing_key_single(
        &self,
        requested: Option<JwsAlgorithm>,
    ) -> Result<(String, String, JwsAlgorithm), SigningKeyLookupError> {
        match requested {
            Some(JwsAlgorithm::Asymmetric(alg)) => {
                let (key_id, private_key, alg) =
                    self.load_asymmetric_signing_key(Some(alg)).await?;
                Ok((key_id, private_key, JwsAlgorithm::Asymmetric(alg)))
            }
            Some(JwsAlgorithm::None) if cfg!(feature = "allow-none-alg") => {
                Ok((String::new(), String::new(), JwsAlgorithm::None))
            }
            Some(_) => Err(SigningKeyLookupError::NoSigningKey),
            None => {
                let (key_id, private_key, alg) = self.load_default_signing_key().await?;
                Ok((key_id, private_key, JwsAlgorithm::Asymmetric(alg)))
            }
        }
    }

    /// The key a JWT access token for `client` is signed with: its own
    /// algorithm preference, or else the ID Token's, so both stay aligned
    /// until an administrator separates them.
    pub async fn load_client_access_token_signing_key(
        &self,
        client: &OpenIdConnectClient,
    ) -> Result<(String, String, JwaSigningAlgorithm), SigningKeyLookupError> {
        let metadata = client.metadata();
        let own = &metadata.settings.access_token_signed_response_algs;
        let requested = if own.is_empty() {
            metadata.id_token_signed_response_algs.as_deref()
        } else {
            Some(own.as_slice())
        };
        let configured = self.load_configured_signing_key(requested).await?;
        self.load_access_token_signing_key(&configured).await
    }

    pub async fn load_access_token_signing_key(
        &self,
        configured_signing_key: &(String, String, JwsAlgorithm),
    ) -> Result<(String, String, JwaSigningAlgorithm), SigningKeyLookupError> {
        if let (key_id, private_key, JwsAlgorithm::Asymmetric(alg)) = configured_signing_key {
            return Ok((key_id.clone(), private_key.clone(), *alg));
        }

        // `none` applies only to ID tokens; access tokens still need a signing key.
        self.load_default_signing_key().await
    }

    pub async fn find_active_signing_key_by_kid(
        &self,
        kid: &str,
        alg: JwaSigningAlgorithm,
    ) -> Result<Option<KeyWithMaterial>, SigningKeyLookupError> {
        let bindings = self.key_repo.list_active_jwks().await?;
        let Some(binding) = find_signing_binding_by_kid(&bindings, kid, alg) else {
            return Ok(None);
        };
        Ok(self.key_repo.find_by_oid(binding.key_oid).await?)
    }

    pub async fn encrypt_id_token(
        &self,
        signed_jwt: &str,
        client: &OpenIdConnectClient,
    ) -> Result<String, ClientEncryptionError> {
        let Some(algorithms) = client
            .metadata()
            .id_token_encrypted_response_algs
            .as_deref()
        else {
            return Ok(signed_jwt.to_owned());
        };
        let credential_repo = self
            .credential_repo
            .as_deref()
            .ok_or(ClientEncryptionError::KeyNotFound)?;
        encrypt_for_client(
            credential_repo,
            client.client().oid,
            signed_jwt.as_bytes(),
            algorithms,
            client
                .metadata()
                .id_token_encrypted_response_encs
                .as_deref(),
            Some("JWT"),
        )
        .await
    }
}

#[derive(Debug, Error)]
pub(super) enum SigningKeyLookupError {
    #[error(transparent)]
    KeyRepo(#[from] KeyRepositoryError),
    #[error("no active signing key")]
    NoSigningKey,
}

#[derive(Debug, Error)]
pub(super) enum JwtSigningError {
    #[error(transparent)]
    InvalidScope(#[from] ScopeParseError),
    #[error(transparent)]
    Jose(#[from] josekit::JoseError),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
    #[error("client credentials disallowed")]
    ClientCredentialsDisallowed,
    #[error("require_auth_time missing")]
    RequireAuthTimeMissing,
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
}

pub(super) struct AccessTokenJwtInput<'a> {
    pub resources: &'a [String],
    pub token_oid: AccessTokenOid,
    pub key_id: &'a str,
    pub private_key_pem: &'a str,
    pub alg: JwaSigningAlgorithm,
    pub issuer: &'a Url,
    pub audience: &'a str,
    pub client_id: &'a str,
    pub subject: &'a str,
    pub principal: AccessTokenPrincipal,
    pub client: &'a OpenIdConnectClient,
    pub user: Option<&'a User>,
    pub protected_session_id: Option<&'a str>,
    pub scope: &'a str,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: &'a [String],
}

pub(super) struct IdTokenJwtInput<'a> {
    pub key_id: &'a str,
    pub private_key_pem: &'a str,
    pub alg: JwsAlgorithm,
    pub issuer: &'a Url,
    pub audience: &'a str,
    pub client: &'a OpenIdConnectClient,
    pub user: &'a User,
    pub nonce: Option<&'a str>,
    pub auth_time: Option<i64>,
    pub acr: Option<AuthenticationContextClass>,
    pub amr: &'a [String],
    pub access_token: Option<&'a str>,
    pub code: Option<&'a str>,
    pub protected_session_id: Option<&'a str>,
    pub standard_claims_scope: Option<&'a ScopeSet>,
    pub claims_request: Option<&'a ClaimsRequest>,
}

fn set_claim(payload: &mut JwtPayload, name: &str, value: Value) -> Result<(), JwtSigningError> {
    payload.set_claim(name, Some(value)).map_err(Into::into)
}

/// Stamps `iat` and, given a lifetime, `exp` as whole-second NumericDates.
///
/// RFC 7519 allows fractional seconds, but josekit's own time setters always
/// write floats (`1797407298.4` or `1797407298.0`), which many relying-party
/// JWT libraries reject. Every token this provider signs goes through here.
pub(crate) fn set_token_times(
    payload: &mut JwtPayload,
    lifetime: Option<Duration>,
) -> Result<(), josekit::JoseError> {
    let issued_at = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    payload.set_claim(JwtClaimNames::IAT, Some(json!(issued_at)))?;
    if let Some(lifetime) = lifetime {
        let expires_at = issued_at.saturating_add(lifetime.as_secs());
        payload.set_claim(JwtClaimNames::EXP, Some(json!(expires_at)))?;
    }
    Ok(())
}

fn base_jwt(
    typ: &str,
    key_id: &str,
    issuer: &Url,
    subject: &str,
    audience: Vec<&str>,
    ttl_seconds: u64,
) -> Result<(JwsHeader, JwtPayload), JwtSigningError> {
    let mut header = JwsHeader::new();
    header.set_token_type(typ);
    header.set_key_id(key_id);

    let mut payload = JwtPayload::new();
    payload.set_issuer(issuer.as_str());
    payload.set_subject(subject);
    payload.set_audience(audience);
    set_token_times(&mut payload, Some(Duration::from_secs(ttl_seconds.max(1))))?;
    Ok((header, payload))
}

fn apply_auth_claims(
    payload: &mut JwtPayload,
    auth_time: Option<i64>,
    acr: Option<AuthenticationContextClass>,
    protected_session_id: Option<&str>,
) -> Result<(), JwtSigningError> {
    if let Some(auth_time) = auth_time {
        set_claim(payload, JwtClaimNames::AUTH_TIME, json!(auth_time))?;
    }
    if let Some(acr) = acr {
        set_claim(payload, JwtClaimNames::ACR, json!(acr.as_str()))?;
    }
    if let Some(sid) = protected_session_id {
        set_claim(payload, JwtClaimNames::SID, json!(sid))?;
    }
    Ok(())
}

pub(super) async fn sign_access_token_jwt(
    input: AccessTokenJwtInput<'_>,
    ttl_seconds: u64,
) -> Result<String, JwtSigningError> {
    if input.principal == AccessTokenPrincipal::Client
        && (input.user.is_some()
            || input.protected_session_id.is_some()
            || input.auth_time.is_some()
            || input.acr.is_some()
            || !input.amr.is_empty())
    {
        return Err(JwtSigningError::ClientCredentialsDisallowed);
    }

    let audience = if input.resources.is_empty() {
        vec![input.audience]
    } else {
        input.resources.iter().map(String::as_str).collect()
    };
    let (header, mut payload) = base_jwt(
        JwtTokenType::ACCESS_TOKEN,
        input.key_id,
        input.issuer,
        input.subject,
        audience,
        ttl_seconds,
    )?;
    payload.set_jwt_id(access_token_id(input.token_oid));
    set_claim(
        &mut payload,
        JwtClaimNames::CLIENT_ID,
        json!(input.client_id),
    )?;
    set_claim(&mut payload, JwtClaimNames::SCOPE, json!(input.scope))?;
    apply_auth_claims(
        &mut payload,
        input.auth_time,
        input.acr,
        input.protected_session_id,
    )?;
    if input.principal == AccessTokenPrincipal::User {
        set_claim(&mut payload, JwtClaimNames::AMR, json!(input.amr))?;
    }
    if input
        .client
        .metadata()
        .settings
        .include_scoped_claims_in_access_token
        && let Some(user) = input.user
    {
        let scope = ScopeSet::parse(input.scope)?;
        for (name, value) in scoped_standard_claims(user, &scope, None, input.issuer.as_str()) {
            set_claim(&mut payload, &name, value)?;
        }
    }

    encode_asymmetric_jwt(payload, header, input.private_key_pem, input.alg).await
}

pub(super) async fn sign_id_token_jwt(
    input: IdTokenJwtInput<'_>,
    ttl_seconds: u64,
) -> Result<String, JwtSigningError> {
    if input.client.metadata().require_auth_time == Some(true) && input.auth_time.is_none() {
        return Err(JwtSigningError::RequireAuthTimeMissing);
    }

    let subject = input
        .client
        .subject_identifier(Uuid::from(input.user.oid), input.issuer);
    let (header, mut payload) = base_jwt(
        "JWT",
        input.key_id,
        input.issuer,
        &subject,
        vec![input.audience],
        ttl_seconds,
    )?;
    set_claim(&mut payload, JwtClaimNames::AZP, json!(input.audience))?;
    set_claim(&mut payload, JwtClaimNames::AMR, json!(input.amr))?;
    if let Some(nonce) = input.nonce {
        set_claim(&mut payload, JwtClaimNames::NONCE, json!(nonce))?;
    }
    apply_auth_claims(
        &mut payload,
        input.auth_time,
        input.acr,
        input.protected_session_id,
    )?;
    for (claim_name, token_val) in [
        (JwtClaimNames::AT_HASH, input.access_token),
        (JwtClaimNames::C_HASH, input.code),
    ] {
        if input.alg != JwsAlgorithm::None
            && let Some(raw) = token_val
        {
            let hash = front_channel_hash(raw, input.alg.as_str())?;
            set_claim(&mut payload, claim_name, json!(hash))?;
        }
    }

    if let Some(scope) = input.standard_claims_scope {
        for (name, value) in scoped_standard_claims(
            input.user,
            scope,
            input.claims_request,
            input.issuer.as_str(),
        ) {
            set_claim(&mut payload, &name, value)?;
        }
    }

    if input.alg == JwsAlgorithm::None {
        #[cfg(feature = "allow-none-alg")]
        return jwt::encode_unsecured(&payload, &header).map_err(Into::into);

        #[cfg(not(feature = "allow-none-alg"))]
        return Err(JwtSigningError::UnsupportedAlgorithm);
    }

    let JwsAlgorithm::Asymmetric(alg) = input.alg else {
        return Err(JwtSigningError::UnsupportedAlgorithm);
    };
    encode_asymmetric_jwt(payload, header, input.private_key_pem, alg).await
}

pub(super) async fn encode_asymmetric_jwt(
    payload: JwtPayload,
    header: JwsHeader,
    private_key_pem: &str,
    alg: JwaSigningAlgorithm,
) -> Result<String, JwtSigningError> {
    let private_key_pem = private_key_pem.to_owned();
    spawn_blocking(move || {
        let signer = asymmetric_signer_from_pem(alg.as_str(), private_key_pem.as_bytes())?;
        jwt::encode_with_signer(&payload, &header, &*signer).map_err(Into::into)
    })
    .await?
}
