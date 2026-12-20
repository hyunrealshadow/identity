use std::error::Error;

use crate::error::error_http_status;
use http::StatusCode;
use identity_application::error::{AppError, ErrorDiagnostics};
use identity_domain::key::{AsymmetricKeyAlgorithm, JwaSigningAlgorithm};
use salvo::{Depot, Request, Router, handler};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use tracing::{error, warn};

use crate::{
    application::install::InstallInput,
    web::controllers::response::{
        AppResponse, JsonWebError, JsonWebResult, app_state, insert_no_store_headers,
        json_response, parse_json,
    },
};

pub fn routes() -> Router {
    Router::with_path("installation").post(install_submit)
}

pub fn status_routes() -> Router {
    Router::with_path("installation/status").get(installation_status)
}

#[derive(Debug, Serialize)]
struct InstallationStatusResponse {
    installed: bool,
    /// Algorithms the first signing key can be created with, in the order offered.
    signing_algorithms: Vec<SigningAlgorithmOption>,
}

#[derive(Debug, Serialize)]
struct SigningAlgorithmOption {
    /// Submitted as `signing_algorithm`.
    #[serde(serialize_with = "serialize_jwa_signing_algorithm")]
    signing_algorithm: JwaSigningAlgorithm,
    /// Submitted as `key_algorithm`.
    #[serde(serialize_with = "serialize_asymmetric_key_algorithm")]
    key_algorithm: AsymmetricKeyAlgorithm,
    /// The key as an operator reads it, such as `RSA 3072`.
    key_name: &'static str,
}

/// One option per algorithm and key type it can use: EdDSA appears once per
/// Edwards curve.
fn signing_algorithm_options() -> Vec<SigningAlgorithmOption> {
    JwaSigningAlgorithm::all()
        .iter()
        .flat_map(|algorithm| {
            algorithm
                .key_algorithms()
                .iter()
                .map(|key| SigningAlgorithmOption {
                    signing_algorithm: *algorithm,
                    key_algorithm: *key,
                    key_name: key.display_name(),
                })
        })
        .collect()
}

#[derive(Debug, Deserialize)]
struct InstallRequest {
    username: String,
    email: String,
    password: String,
    domain: String,
    application_url: String,
    /// Defaulted so a missing field reaches install validation as the
    /// localized "console URL required" error instead of a transport error.
    #[serde(default)]
    console_url: String,
    /// Empty or missing reaches install validation as the localized
    /// "choose a signing algorithm" error: the installer has no default.
    #[serde(default, deserialize_with = "deserialize_opt_jwa_signing_algorithm")]
    signing_algorithm: Option<JwaSigningAlgorithm>,
    /// Needed only where the algorithm offers several keys (EdDSA).
    #[serde(default, deserialize_with = "deserialize_opt_asymmetric_key_algorithm")]
    key_algorithm: Option<AsymmetricKeyAlgorithm>,
}

fn serialize_jwa_signing_algorithm<S: Serializer>(
    value: &JwaSigningAlgorithm,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(value.as_str())
}

fn deserialize_opt_jwa_signing_algorithm<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<JwaSigningAlgorithm>, D::Error> {
    let raw = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(None);
    }
    raw.parse().map(Some).map_err(D::Error::custom)
}

fn asymmetric_key_algorithm_wire(value: AsymmetricKeyAlgorithm) -> &'static str {
    match value {
        AsymmetricKeyAlgorithm::MlDsa44 => "ML_DSA_44",
        AsymmetricKeyAlgorithm::MlDsa65 => "ML_DSA_65",
        AsymmetricKeyAlgorithm::MlDsa87 => "ML_DSA_87",
        AsymmetricKeyAlgorithm::MlKem768X25519 => "ML_KEM_768_X25519",
        AsymmetricKeyAlgorithm::MlKem768 => "ML_KEM_768",
        AsymmetricKeyAlgorithm::MlKem1024 => "ML_KEM_1024",
        AsymmetricKeyAlgorithm::Rsa2048 => "RSA_2048",
        AsymmetricKeyAlgorithm::Rsa3072 => "RSA_3072",
        AsymmetricKeyAlgorithm::Rsa4096 => "RSA_4096",
        AsymmetricKeyAlgorithm::EcdsaP256 => "ECDSA_P256",
        AsymmetricKeyAlgorithm::EcdsaP384 => "ECDSA_P384",
        AsymmetricKeyAlgorithm::EcdsaP521 => "ECDSA_P521",
        AsymmetricKeyAlgorithm::EcdsaSecp256k1 => "ECDSA_SECP256K1",
        AsymmetricKeyAlgorithm::Ed25519 => "ED25519",
        AsymmetricKeyAlgorithm::Ed448 => "ED448",
        AsymmetricKeyAlgorithm::X25519 => "X25519",
        AsymmetricKeyAlgorithm::X448 => "X448",
    }
}

fn parse_asymmetric_key_algorithm_wire(raw: &str) -> Option<AsymmetricKeyAlgorithm> {
    match raw {
        "ML_DSA_44" => Some(AsymmetricKeyAlgorithm::MlDsa44),
        "ML_DSA_65" => Some(AsymmetricKeyAlgorithm::MlDsa65),
        "ML_DSA_87" => Some(AsymmetricKeyAlgorithm::MlDsa87),
        "ML_KEM_768_X25519" => Some(AsymmetricKeyAlgorithm::MlKem768X25519),
        "ML_KEM_768" => Some(AsymmetricKeyAlgorithm::MlKem768),
        "ML_KEM_1024" => Some(AsymmetricKeyAlgorithm::MlKem1024),
        "RSA_2048" => Some(AsymmetricKeyAlgorithm::Rsa2048),
        "RSA_3072" => Some(AsymmetricKeyAlgorithm::Rsa3072),
        "RSA_4096" => Some(AsymmetricKeyAlgorithm::Rsa4096),
        "ECDSA_P256" => Some(AsymmetricKeyAlgorithm::EcdsaP256),
        "ECDSA_P384" => Some(AsymmetricKeyAlgorithm::EcdsaP384),
        "ECDSA_P521" => Some(AsymmetricKeyAlgorithm::EcdsaP521),
        "ECDSA_SECP256K1" => Some(AsymmetricKeyAlgorithm::EcdsaSecp256k1),
        "ED25519" => Some(AsymmetricKeyAlgorithm::Ed25519),
        "ED448" => Some(AsymmetricKeyAlgorithm::Ed448),
        "X25519" => Some(AsymmetricKeyAlgorithm::X25519),
        "X448" => Some(AsymmetricKeyAlgorithm::X448),
        _ => None,
    }
}

fn serialize_asymmetric_key_algorithm<S: Serializer>(
    value: &AsymmetricKeyAlgorithm,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(asymmetric_key_algorithm_wire(*value))
}

fn deserialize_opt_asymmetric_key_algorithm<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AsymmetricKeyAlgorithm>, D::Error> {
    // The installer submits an empty value while no algorithm is chosen.
    let raw = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_asymmetric_key_algorithm_wire(&raw)
        .map(Some)
        .ok_or_else(|| D::Error::custom(format!("unsupported asymmetric key algorithm: {raw}")))
}

#[derive(Debug, Serialize)]
struct InstallResponse {
    status: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InstallFailureLogContext {
    domain: String,
    signing_algorithm: String,
}

impl InstallFailureLogContext {
    fn from_request(request: &InstallRequest) -> Self {
        Self {
            domain: request.domain.clone(),
            signing_algorithm: request
                .signing_algorithm
                .map_or("", |algorithm| algorithm.as_str())
                .to_owned(),
        }
    }
}

fn should_log_install_failure_as_error(error: &AppError) -> bool {
    error_http_status(error.kind()).is_server_error()
}

fn log_install_failure(error: &AppError, request: &InstallRequest) {
    let context = InstallFailureLogContext::from_request(request);

    if should_log_install_failure_as_error(error) {
        let diagnostics = ErrorDiagnostics::from_error(error);
        error!(
            error = %error,
            has_source = Error::source(error).is_some(),
            error_cause = %diagnostics.cause,
            error_operation = diagnostics.operation,
            stacktrace = diagnostics.backtrace.map(ToString::to_string),
            code = error.code(),
            domain = %context.domain,
            signing_algorithm = %context.signing_algorithm,
            "install submission failed"
        );
    } else {
        warn!(
            error = %error,
            code = error.code(),
            domain = %context.domain,
            signing_algorithm = %context.signing_algorithm,
            "install submission rejected"
        );
    }
}

#[handler]
async fn installation_status(depot: &mut Depot) -> JsonWebResult<AppResponse> {
    let ctx = app_state(depot).map_err(JsonWebError)?;
    let mut response = json_response(
        StatusCode::OK,
        InstallationStatusResponse {
            installed: ctx.services().install().is_initialized(),
            signing_algorithms: signing_algorithm_options(),
        },
    );
    insert_no_store_headers(&mut response);
    Ok(response.into())
}

#[handler]
async fn install_submit(depot: &mut Depot, req: &mut Request) -> JsonWebResult<AppResponse> {
    let ctx = app_state(depot).map_err(JsonWebError)?;
    let request: InstallRequest = parse_json(req).await.map_err(JsonWebError)?;

    // Everything else — the already-initialized guard and the algorithm name —
    // belongs to the installation use case, not to the transport.
    let input = InstallInput {
        username: request.username.clone(),
        email: request.email.clone(),
        password: request.password.clone(),
        domain: request.domain.clone(),
        application_url: request.application_url.clone(),
        console_url: request.console_url.clone(),
        signing_algorithm: request.signing_algorithm,
        key_algorithm: request.key_algorithm,
    };

    ctx.services()
        .install()
        .install(input)
        .await
        .map_err(|error| {
            log_install_failure(&error, &request);
            JsonWebError(error)
        })?;

    let mut response = json_response(
        StatusCode::CREATED,
        InstallResponse {
            status: "installed",
        },
    );
    insert_no_store_headers(&mut response);
    Ok(response.into())
}

#[cfg(test)]
mod tests {
    use identity_domain::key::{AsymmetricKeyAlgorithm, JwaSigningAlgorithm};

    use super::{InstallFailureLogContext, InstallRequest, should_log_install_failure_as_error};

    #[test]
    fn internal_install_errors_are_logged_with_sanitized_context() {
        let request = InstallRequest {
            username: "admin".to_owned(),
            email: "admin@example.com".to_owned(),
            password: "super-secret-password".to_owned(),
            domain: "identity.example.com".to_owned(),
            application_url: "https://login.example.com".to_owned(),
            console_url: "https://console.example.com".to_owned(),
            signing_algorithm: Some(JwaSigningAlgorithm::EdDsa),
            key_algorithm: Some(AsymmetricKeyAlgorithm::Ed25519),
        };
        let error = crate::application::error::codes::common::error::InternalError.into_error();

        let context = InstallFailureLogContext::from_request(&request);

        assert!(should_log_install_failure_as_error(&error));
        assert_eq!(context.domain, "identity.example.com");
        assert_eq!(context.signing_algorithm, "EdDSA");
    }

    #[test]
    fn an_installer_form_without_a_chosen_algorithm_reaches_install_validation() {
        let body = serde_json::json!({
            "username": "admin",
            "email": "admin@example.com",
            "password": "secret",
            "domain": "identity.example.com",
            "application_url": "https://login.example.com",
            "signing_algorithm": "",
            "key_algorithm": "",
        });
        let request: InstallRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(request.signing_algorithm, None);
        assert_eq!(request.key_algorithm, None);

        let mut chosen = body;
        chosen["signing_algorithm"] = "ML-DSA-65".into();
        chosen["key_algorithm"] = "ML_DSA_65".into();
        let request: InstallRequest = serde_json::from_value(chosen.clone()).unwrap();
        assert_eq!(
            request.signing_algorithm,
            Some(JwaSigningAlgorithm::MlDsa65)
        );
        assert_eq!(request.key_algorithm, Some(AsymmetricKeyAlgorithm::MlDsa65));

        chosen["key_algorithm"] = "NOT_A_KEY".into();
        assert!(serde_json::from_value::<InstallRequest>(chosen).is_err());
    }
}
