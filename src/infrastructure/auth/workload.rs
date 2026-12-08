use std::{
    env, fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use async_trait::async_trait;
use identity_application::openid_connect::jose::asymmetric_verifier_from_public_jwk;
use identity_domain::{
    key::PublicJwk,
    openid_connect::{AuthenticatedWorkload, BuiltInWorkload, WorkloadAuthenticator},
};
use josekit::{jwt, jwt::JwtPayload};
use reqwest::{Certificate, Client, RequestBuilder, Response, Url, redirect::Policy};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, from_value, to_value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::config::{
    KubernetesServiceAccountConfig, SecretSource, WorkloadConfig, WorkloadsConfig,
};

const JWKS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const JWKS_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(10);
const KUBERNETES_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KUBERNETES_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KUBERNETES_DOCUMENT_BYTES: usize = 1024 * 1024;

fn is_valid_static_token(token: &str) -> bool {
    let trimmed = token.trim();
    trimmed.chars().count() >= 32 && !trimmed.chars().any(char::is_whitespace)
}

fn token_digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.trim().as_bytes()).to_vec()
}

/// Bind each configured credential source to its own internal workload identity.
pub fn build_workload_authenticator(
    config: &WorkloadsConfig,
) -> Result<Arc<dyn WorkloadAuthenticator>, String> {
    let mut adapters = Vec::new();
    for (identity, config) in [
        (BuiltInWorkload::Login, &config.login),
        (BuiltInWorkload::Console, &config.console),
    ] {
        adapters.push(build_named_workload_authenticator(config, identity)?);
    }
    Ok(Arc::new(AnyWorkloadAuthenticator::new(adapters)))
}

fn build_named_workload_authenticator(
    config: &WorkloadConfig,
    identity: BuiltInWorkload,
) -> Result<Arc<dyn WorkloadAuthenticator>, String> {
    let mut adapters: Vec<Arc<dyn WorkloadAuthenticator>> = Vec::new();
    if !config.static_tokens.is_empty() {
        let mut files = Vec::new();
        let mut inline_tokens = Vec::new();
        for source in &config.static_tokens {
            match source.source() {
                Some(SecretSource::File(path)) => files.push(PathBuf::from(path)),
                Some(SecretSource::Environment(name)) => {
                    inline_tokens.push(env::var(name).map_err(|error| {
                        format!("failed to read static token from {name}: {error}")
                    })?);
                }
                Some(SecretSource::Inline(token)) => inline_tokens.push(token.to_owned()),
                None => {}
            }
        }
        adapters.push(Arc::new(StaticTokenWorkloadAuthenticator::new(
            files,
            inline_tokens,
            identity,
        )?));
    }
    if config.kubernetes_service_account.enabled {
        let http = kubernetes_http_client(&config.kubernetes_service_account)?;
        adapters.push(Arc::new(
            KubernetesServiceAccountWorkloadAuthenticator::new(
                &config.kubernetes_service_account,
                http,
                identity,
            ),
        ));
    }
    Ok(Arc::new(AnyWorkloadAuthenticator::new(adapters)))
}

fn kubernetes_http_client(config: &KubernetesServiceAccountConfig) -> Result<Client, String> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(KUBERNETES_HTTP_CONNECT_TIMEOUT)
        .timeout(KUBERNETES_HTTP_TIMEOUT);
    if let Some(path) = config.ca_file.as_deref() {
        let pem = fs::read(path).map_err(|error| {
            format!("failed to read Kubernetes issuer CA bundle {path}: {error}")
        })?;
        let certificates = Certificate::from_pem_bundle(&pem).map_err(|error| {
            format!("failed to parse Kubernetes issuer CA bundle {path}: {error}")
        })?;
        if certificates.is_empty() {
            return Err(format!(
                "Kubernetes issuer CA bundle {path} contains no certificates"
            ));
        }
        builder = builder.tls_certs_merge(certificates);
    }
    builder
        .build()
        .map_err(|error| format!("failed to build Kubernetes issuer HTTP client: {error}"))
}

/// Authenticates a configured workload with a deployer-managed 256-bit static
/// token read from files (or an inline fallback for local development).
///
/// Token files are re-read on every authentication attempt so the accepted
/// set can change without restarting Identity.
pub struct StaticTokenWorkloadAuthenticator {
    identity: BuiltInWorkload,
    files: Vec<PathBuf>,
    inline_digests: Vec<Vec<u8>>,
}

impl StaticTokenWorkloadAuthenticator {
    /// Creates the authenticator from token files plus resolved environment
    /// tokens. Fails when no source is configured.
    pub fn new(
        files: Vec<PathBuf>,
        inline_tokens: Vec<String>,
        identity: BuiltInWorkload,
    ) -> Result<Self, String> {
        if files.is_empty() && inline_tokens.is_empty() {
            return Err(
                "workload static token requires at least one token file or an inline token"
                    .to_owned(),
            );
        }
        let mut sources: Vec<String> = Vec::new();
        for file in &files {
            sources.push(fs::read_to_string(file).map_err(|error| {
                format!(
                    "failed to read workload token file {}: {error}",
                    file.display()
                )
            })?);
        }
        sources.extend(inline_tokens.iter().cloned());
        if !sources.iter().all(|token| is_valid_static_token(token)) {
            return Err(
                "workload static tokens must contain at least 32 non-whitespace characters"
                    .to_owned(),
            );
        }
        Ok(Self {
            identity,
            files,
            inline_digests: inline_tokens
                .iter()
                .map(|token| token_digest(token))
                .collect(),
        })
    }

    async fn read_digests(&self) -> Vec<Vec<u8>> {
        let mut digests = Vec::new();
        for file in &self.files {
            match tokio::fs::read_to_string(file).await {
                Ok(token) if is_valid_static_token(&token) => {
                    digests.push(token_digest(&token));
                }
                Ok(_) => {
                    tracing::warn!(
                        path = %file.display(),
                        "ignoring workload static token file shorter than 32 non-whitespace characters"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        path = %file.display(),
                        error = %error,
                        "failed to read workload static token file"
                    );
                }
            }
        }
        digests.extend(self.inline_digests.iter().cloned());
        digests
    }
}

#[async_trait]
impl WorkloadAuthenticator for StaticTokenWorkloadAuthenticator {
    async fn authenticate(&self, token: &str) -> Option<AuthenticatedWorkload> {
        if !is_valid_static_token(token) {
            return None;
        }
        let presented = token_digest(token);
        let valid = self
            .read_digests()
            .await
            .iter()
            .any(|expected| bool::from(presented.ct_eq(expected)));
        valid.then_some(AuthenticatedWorkload(self.identity))
    }
}

/// Authenticates a configured workload with a Kubernetes projected ServiceAccount
/// token. The token is verified against the cluster issuer's JWKS and must
/// carry the configured audience and the exact configured ServiceAccount
/// subject.
pub struct KubernetesServiceAccountWorkloadAuthenticator {
    identity: BuiltInWorkload,
    config: KubernetesServiceAccountConfig,
    http: Client,
    keys: Mutex<Option<(Instant, Vec<PublicJwk>)>>,
}

impl KubernetesServiceAccountWorkloadAuthenticator {
    #[must_use]
    pub fn new(
        config: &KubernetesServiceAccountConfig,
        http: Client,
        identity: BuiltInWorkload,
    ) -> Self {
        Self {
            identity,
            config: config.clone(),
            http,
            keys: Mutex::new(None),
        }
    }

    async fn request(&self, url: &str) -> Result<RequestBuilder, String> {
        let request = self.http.get(url);
        let Some(path) = self.config.token_file.as_deref() else {
            return Ok(request);
        };
        let issuer = Url::parse(&self.config.issuer)
            .map_err(|error| format!("invalid Kubernetes issuer URL: {error}"))?;
        let target = Url::parse(url)
            .map_err(|error| format!("invalid Kubernetes discovery URL: {error}"))?;
        if issuer.origin() != target.origin() {
            return Ok(request);
        }
        let token = tokio::fs::read_to_string(path).await.map_err(|error| {
            format!("failed to read Kubernetes issuer bearer token {path}: {error}")
        })?;
        let token = token.trim();
        if token.is_empty() {
            return Err(format!(
                "Kubernetes issuer bearer token {path} must not be empty"
            ));
        }
        Ok(request.bearer_auth(token))
    }

    async fn read_bounded_json<T: DeserializeOwned>(
        mut response: Response,
        label: &str,
    ) -> Result<T, String> {
        if response
            .content_length()
            .is_some_and(|length| length > MAX_KUBERNETES_DOCUMENT_BYTES as u64)
        {
            return Err(format!("{label} exceeded maximum size"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| format!("failed to read {label}: {error}"))?
        {
            if body.len() + chunk.len() > MAX_KUBERNETES_DOCUMENT_BYTES {
                return Err(format!("{label} exceeded maximum size"));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|error| format!("invalid {label}: {error}"))
    }

    async fn jwks(&self, force_refresh: bool) -> Result<Vec<PublicJwk>, String> {
        let mut guard = self.keys.lock().await;
        if let Some((fetched_at, keys)) = guard.as_ref() {
            let max_age = if force_refresh {
                JWKS_REFRESH_MIN_INTERVAL
            } else {
                JWKS_CACHE_TTL
            };
            if fetched_at.elapsed() < max_age {
                return Ok(keys.clone());
            }
        }
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let discovery_response = self
            .request(&discovery_url)
            .await?
            .send()
            .await
            .map_err(|error| format!("failed to fetch cluster OIDC discovery: {error}"))?
            .error_for_status()
            .map_err(|error| format!("cluster OIDC discovery failed: {error}"))?;
        let discovery: OidcDiscovery =
            Self::read_bounded_json(discovery_response, "cluster OIDC discovery").await?;
        let jwks_response = self
            .request(&discovery.jwks_uri)
            .await?
            .send()
            .await
            .map_err(|error| format!("failed to fetch cluster JWKS: {error}"))?
            .error_for_status()
            .map_err(|error| format!("cluster JWKS fetch failed: {error}"))?;
        let jwks: Jwks = Self::read_bounded_json(jwks_response, "cluster JWKS").await?;
        let keys = jwks
            .keys
            .into_iter()
            .filter_map(|key| {
                from_value::<identity_application::key::jwk_wire::PublicJwkWire>(
                    to_value(key).ok()?,
                )
                .ok()
                .map(PublicJwk::from)
            })
            .collect::<Vec<_>>();
        if keys.is_empty() {
            return Err("cluster JWKS contained no usable keys".to_owned());
        }
        *guard = Some((Instant::now(), keys.clone()));
        Ok(keys)
    }

    fn verify_with_keys(
        &self,
        token: &str,
        keys: &[PublicJwk],
        header_alg: &str,
        header_kid: Option<&str>,
    ) -> Option<AuthenticatedWorkload> {
        let has_matching_kid =
            header_kid.is_some_and(|kid| keys.iter().any(|key| key.key_id() == Some(kid)));

        for key in keys {
            if let Some(kid) = header_kid {
                if has_matching_kid && key.key_id() != Some(kid) {
                    continue;
                }
                if !has_matching_kid && key.key_id().is_some() {
                    continue;
                }
            }
            if let Some(key_alg) = key.algorithm()
                && key_alg != header_alg
            {
                continue;
            }
            let Ok(verifier) = asymmetric_verifier_from_public_jwk(header_alg, key) else {
                continue;
            };
            let Ok((payload, _)) = jwt::decode_with_verifier(token, &*verifier) else {
                continue;
            };
            if self.valid_claims(&payload) {
                return Some(AuthenticatedWorkload(self.identity));
            }
        }
        None
    }

    fn valid_claims(&self, payload: &JwtPayload) -> bool {
        let Some(subject) = payload.subject() else {
            return false;
        };
        let expected_subject = format!(
            "system:serviceaccount:{}:{}",
            self.config.namespace, self.config.service_account
        );
        if subject != expected_subject {
            return false;
        }
        if payload.issuer() != Some(self.config.issuer.as_str()) {
            return false;
        }
        let audience_matches = payload.audience().is_some_and(|audiences| {
            audiences
                .iter()
                .any(|audience| *audience == self.config.audience)
        });
        if !audience_matches {
            return false;
        }
        let now = SystemTime::now();
        if payload
            .not_before()
            .is_some_and(|not_before| not_before > now)
        {
            return false;
        }
        payload.expires_at().is_some_and(|expires| expires > now)
    }
}

#[async_trait]
impl WorkloadAuthenticator for KubernetesServiceAccountWorkloadAuthenticator {
    async fn authenticate(&self, token: &str) -> Option<AuthenticatedWorkload> {
        if token.split('.').count() != 3 {
            return None;
        }
        let header = jwt::decode_header(token).ok()?;
        let header_alg = header.claim("alg").and_then(Value::as_str)?.to_owned();
        let header_kid = header
            .claim("kid")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let keys = match self.jwks(false).await {
            Ok(keys) => keys,
            Err(error) => {
                tracing::warn!(error = %error, "failed to load Kubernetes workload JWKS");
                return None;
            }
        };
        if let Some(workload) =
            self.verify_with_keys(token, &keys, &header_alg, header_kid.as_deref())
        {
            return Some(workload);
        }

        let refreshed_keys = match self.jwks(true).await {
            Ok(keys) => keys,
            Err(error) => {
                tracing::warn!(error = %error, "failed to refresh Kubernetes workload JWKS");
                return None;
            }
        };
        self.verify_with_keys(token, &refreshed_keys, &header_alg, header_kid.as_deref())
    }
}

/// Accepts matching adapters only when they agree on one workload identity.
pub struct AnyWorkloadAuthenticator {
    adapters: Vec<Arc<dyn WorkloadAuthenticator>>,
}

impl AnyWorkloadAuthenticator {
    #[must_use]
    pub fn new(adapters: Vec<Arc<dyn WorkloadAuthenticator>>) -> Self {
        Self { adapters }
    }
}

#[async_trait]
impl WorkloadAuthenticator for AnyWorkloadAuthenticator {
    async fn authenticate(&self, token: &str) -> Option<AuthenticatedWorkload> {
        let mut matched = None;
        for adapter in &self.adapters {
            if let Some(workload) = adapter.authenticate(token).await {
                if matched.is_some_and(|previous| previous != workload) {
                    return None;
                }
                matched = Some(workload);
            }
        }
        matched
    }
}

#[derive(Debug, Deserialize)]
struct OidcDiscovery {
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct Jwks {
    keys: Vec<Value>,
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use identity_domain::openid_connect::{
        AuthenticatedWorkload, BuiltInWorkload, WorkloadAuthenticator as _,
    };
    use josekit::jwt::JwtPayload;
    use reqwest::Client;

    use super::{
        KubernetesServiceAccountWorkloadAuthenticator, StaticTokenWorkloadAuthenticator,
        kubernetes_http_client,
    };
    use crate::config::KubernetesServiceAccountConfig;

    #[tokio::test]
    async fn workload_credentials_are_isolated_and_ambiguous_sources_are_rejected() {
        use crate::config::{SecretSourceConfig, WorkloadConfig, WorkloadsConfig};
        let source = |token: &str| WorkloadConfig {
            static_tokens: vec![SecretSourceConfig {
                file: None,
                environment: None,
                token: Some(token.to_owned()),
            }],
            ..Default::default()
        };
        let mut config = WorkloadsConfig {
            login: source("login-workload-test-credential-0123456789"),
            console: source("console-workload-test-credential-0123456789"),
        };
        let auth = super::build_workload_authenticator(&config).unwrap();
        assert_eq!(
            auth.authenticate("console-workload-test-credential-0123456789")
                .await,
            Some(AuthenticatedWorkload(BuiltInWorkload::Console))
        );
        assert_eq!(
            auth.authenticate("login-workload-test-credential-0123456789")
                .await,
            Some(AuthenticatedWorkload(BuiltInWorkload::Login))
        );
        assert!(
            auth.authenticate("unknown-workload-credential-0123456789")
                .await
                .is_none()
        );
        config.console = config.login.clone();
        let auth = super::build_workload_authenticator(&config).unwrap();
        assert!(
            auth.authenticate("login-workload-test-credential-0123456789")
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn static_token_accepts_resolved_environment_tokens() {
        let token = "environment-workload-token-0123456789abcdef".to_owned();
        let authenticator = StaticTokenWorkloadAuthenticator::new(
            Vec::new(),
            vec![token.clone()],
            BuiltInWorkload::Login,
        )
        .unwrap();

        assert_eq!(
            authenticator.authenticate(&token).await,
            Some(AuthenticatedWorkload(BuiltInWorkload::Login))
        );
    }

    #[test]
    fn kubernetes_claims_require_exact_service_account_subject_and_expiry() {
        let config = KubernetesServiceAccountConfig {
            enabled: true,
            audience: "identity-internal".to_owned(),
            service_account: "identity-login".to_owned(),
            namespace: "identity".to_owned(),
            issuer: "https://kubernetes.default.svc.cluster.local".to_owned(),
            ca_file: None,
            token_file: None,
        };
        let authenticator = KubernetesServiceAccountWorkloadAuthenticator::new(
            &config,
            Client::new(),
            BuiltInWorkload::Login,
        );
        let mut payload = JwtPayload::new();
        payload.set_issuer(&config.issuer);
        payload.set_subject("system:serviceaccount:identity:identity-login");
        payload.set_audience(vec![config.audience.clone()]);
        payload.set_expires_at(&(SystemTime::now() + Duration::from_secs(60)));

        assert!(authenticator.valid_claims(&payload));

        payload.set_subject("system:serviceaccount:other:identity-login");
        assert!(!authenticator.valid_claims(&payload));

        payload.set_subject("system:serviceaccount:identity:identity-login");
        payload.set_not_before(&(SystemTime::now() + Duration::from_secs(60)));
        assert!(!authenticator.valid_claims(&payload));

        payload.set_not_before(&(SystemTime::now() - Duration::from_secs(5)));
        assert!(authenticator.valid_claims(&payload));

        payload.set_claim("exp", None).unwrap();
        assert!(!authenticator.valid_claims(&payload));
    }

    #[test]
    fn kubernetes_http_client_rejects_a_missing_ca_bundle() {
        let config = KubernetesServiceAccountConfig {
            enabled: true,
            audience: "identity-internal".to_owned(),
            service_account: "identity-login".to_owned(),
            namespace: "identity".to_owned(),
            issuer: "https://kubernetes.default.svc.cluster.local".to_owned(),
            ca_file: Some("this-kubernetes-ca-does-not-exist.crt".to_owned()),
            token_file: None,
        };

        let error = kubernetes_http_client(&config).unwrap_err();

        assert!(error.contains("failed to read Kubernetes issuer CA bundle"));
    }

    #[tokio::test]
    async fn kubernetes_request_rejects_a_missing_same_origin_bearer_token() {
        let config = KubernetesServiceAccountConfig {
            enabled: true,
            audience: "identity-internal".to_owned(),
            service_account: "identity-login".to_owned(),
            namespace: "identity".to_owned(),
            issuer: "https://kubernetes.default.svc.cluster.local".to_owned(),
            ca_file: None,
            token_file: Some("this-kubernetes-token-does-not-exist".to_owned()),
        };
        let authenticator = KubernetesServiceAccountWorkloadAuthenticator::new(
            &config,
            Client::new(),
            BuiltInWorkload::Login,
        );

        let error = authenticator
            .request("https://kubernetes.default.svc.cluster.local/openid/v1/jwks")
            .await
            .unwrap_err();

        assert!(error.contains("failed to read Kubernetes issuer bearer token"));
        assert!(
            authenticator
                .request("https://external.example.com/openid/v1/jwks")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn reloaded_short_or_whitespace_static_token_file_is_ignored() {
        let dir =
            std::env::temp_dir().join(format!("workload-token-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        let valid_token = "valid-workload-token-0123456789abcdef";
        std::fs::write(&file, valid_token).unwrap();

        let authenticator = StaticTokenWorkloadAuthenticator::new(
            vec![file.clone()],
            Vec::new(),
            BuiltInWorkload::Login,
        )
        .unwrap();
        assert!(authenticator.authenticate(valid_token).await.is_some());

        std::fs::write(&file, "short").unwrap();
        assert!(authenticator.authenticate("short").await.is_none());

        std::fs::write(&file, "token with spaces 0123456789abcdef").unwrap();
        assert!(
            authenticator
                .authenticate("token with spaces 0123456789abcdef")
                .await
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn kubernetes_authenticator_verifies_ec_key_without_alg_and_refreshes_on_rotation() {
        use identity_domain::key::PublicJwk;
        use josekit::jwk::{Jwk, alg::ec::EcCurve};
        use josekit::jws::{ES256, JwsHeader};
        use josekit::jwt;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let old_pair = Jwk::generate_ec_key(EcCurve::P256).unwrap();
        let new_pair = Jwk::generate_ec_key(EcCurve::P256).unwrap();

        let mut old_pub = old_pair.to_public_key().unwrap();
        old_pub.set_key_id("old-ec-key");
        let mut new_pub = new_pair.to_public_key().unwrap();
        new_pub.set_key_id("rotated-ec-key");
        // Intentionally omit `alg` on the JWKS entry to verify EC key handling without `alg` fallback.
        let new_pub_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&new_pub).unwrap()).unwrap();
        assert!(new_pub_json.get("alg").is_none());

        let _old_jwks = serde_json::json!({ "keys": [old_pub] }).to_string();
        let new_jwks = serde_json::json!({ "keys": [new_pub] }).to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let jwks_calls = std::sync::Arc::new(AtomicUsize::new(0));
        let jwks_calls_srv = std::sync::Arc::clone(&jwks_calls);
        let issuer_srv = issuer.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let jwks_calls = std::sync::Arc::clone(&jwks_calls_srv);
                let new_jwks = new_jwks.clone();
                let issuer = issuer_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = if path == "/.well-known/openid-configuration" {
                        serde_json::json!({ "jwks_uri": format!("{issuer}/jwks") }).to_string()
                    } else if path == "/jwks" {
                        jwks_calls.fetch_add(1, Ordering::SeqCst);
                        new_jwks
                    } else {
                        "{}".to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let config = KubernetesServiceAccountConfig {
            enabled: true,
            audience: "identity-internal".to_owned(),
            service_account: "identity-login".to_owned(),
            namespace: "identity".to_owned(),
            issuer: issuer.clone(),
            ca_file: None,
            token_file: None,
        };
        let authenticator = KubernetesServiceAccountWorkloadAuthenticator::new(
            &config,
            Client::new(),
            BuiltInWorkload::Login,
        );

        let mut header = JwsHeader::new();
        header.set_key_id("rotated-ec-key");
        let mut payload = JwtPayload::new();
        payload.set_issuer(&issuer);
        payload.set_subject("system:serviceaccount:identity:identity-login");
        payload.set_audience(vec!["identity-internal".to_owned()]);
        payload.set_expires_at(&(SystemTime::now() + Duration::from_secs(60)));
        let signer = ES256.signer_from_jwk(&new_pair).unwrap();
        let rotated_jwt = jwt::encode_with_signer(&payload, &header, &signer).unwrap();

        // Seed cache with an expired-refresh-interval snapshot holding only the old key.
        let old_parsed: PublicJwk = serde_json::from_str::<
            identity_application::key::jwk_wire::PublicJwkWire,
        >(&serde_json::to_string(&old_pub).unwrap())
        .unwrap()
        .into();
        *authenticator.keys.lock().await = Some((
            std::time::Instant::now() - Duration::from_secs(15),
            vec![old_parsed],
        ));

        let result = authenticator.authenticate(&rotated_jwt).await;
        assert_eq!(result, Some(AuthenticatedWorkload(BuiltInWorkload::Login)));
        assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

        server.abort();
    }
}
