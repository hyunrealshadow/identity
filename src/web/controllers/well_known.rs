use http::StatusCode;
use identity_domain::protocol::OpenIdProviderMetadata;
use salvo::{Depot, Request, Response, Router, handler};
use serde::Serialize;
use serde_json::{Value, json};

use super::response::{JsonWebResult, app_state, render_json};
use crate::{
    application::{
        error::AppError, key::jwk_wire::PublicJwkWire,
        openid_connect::provider::OpenIdProviderService,
    },
    cors::{ClientCors, preflight},
};

#[derive(Debug, Clone, Serialize)]
pub struct JsonWebKeySetResponse {
    keys: Vec<PublicJwkWire>,
}

fn is_empty_opt_vec<T>(value: &Option<Vec<T>>) -> bool {
    value.as_ref().is_none_or(Vec::is_empty)
}

#[derive(Debug, Clone, Serialize)]
struct OpenIdProviderMetadataResponse {
    issuer: url::Url,
    authorization_endpoint: url::Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_endpoint: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pushed_authorization_request_endpoint: Option<url::Url>,
    require_pushed_authorization_requests: bool,
    revocation_endpoint: url::Url,
    introspection_endpoint: url::Url,
    introspection_endpoint_auth_methods_supported: Vec<String>,
    introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    revocation_endpoint_auth_methods_supported: Vec<String>,
    revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    userinfo_endpoint: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_authorization_endpoint: Option<url::Url>,
    jwks_uri: url::Url,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_endpoint: Option<url::Url>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    scopes_supported: Option<Vec<String>>,
    response_types_supported: Vec<String>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    response_modes_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    grant_types_supported: Option<Vec<String>>,
    code_challenge_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    acr_values_supported: Option<Vec<String>>,
    subject_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    id_token_encryption_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    id_token_encryption_enc_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    userinfo_signing_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    userinfo_encryption_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    userinfo_encryption_enc_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    request_object_signing_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    request_object_encryption_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    request_object_encryption_enc_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    token_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    display_values_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    claim_types_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    claims_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_documentation: Option<url::Url>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    claims_locales_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "is_empty_opt_vec")]
    ui_locales_supported: Option<Vec<String>>,
    claims_parameter_supported: bool,
    request_parameter_supported: bool,
    request_uri_parameter_supported: bool,
    require_request_uri_registration: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    op_policy_uri: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    op_tos_uri: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_session_endpoint: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    check_session_iframe: Option<url::Url>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frontchannel_logout_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frontchannel_logout_session_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_session_supported: Option<bool>,
}

impl From<OpenIdProviderMetadata> for OpenIdProviderMetadataResponse {
    fn from(m: OpenIdProviderMetadata) -> Self {
        Self {
            issuer: m.issuer,
            authorization_endpoint: m.authorization_endpoint,
            token_endpoint: m.token_endpoint,
            pushed_authorization_request_endpoint: m.pushed_authorization_request_endpoint,
            require_pushed_authorization_requests: m.require_pushed_authorization_requests,
            revocation_endpoint: m.revocation_endpoint,
            introspection_endpoint: m.introspection_endpoint,
            introspection_endpoint_auth_methods_supported: m
                .introspection_endpoint_auth_methods_supported,
            introspection_endpoint_auth_signing_alg_values_supported: m
                .introspection_endpoint_auth_signing_alg_values_supported,
            revocation_endpoint_auth_methods_supported: m
                .revocation_endpoint_auth_methods_supported,
            revocation_endpoint_auth_signing_alg_values_supported: m
                .revocation_endpoint_auth_signing_alg_values_supported,
            userinfo_endpoint: m.userinfo_endpoint,
            device_authorization_endpoint: m.device_authorization_endpoint,
            jwks_uri: m.jwks_uri,
            registration_endpoint: m.registration_endpoint,
            scopes_supported: m.scopes_supported,
            response_types_supported: m.response_types_supported,
            response_modes_supported: m.response_modes_supported,
            grant_types_supported: m.grant_types_supported,
            code_challenge_methods_supported: m.code_challenge_methods_supported,
            acr_values_supported: m.acr_values_supported,
            subject_types_supported: m.subject_types_supported,
            id_token_signing_alg_values_supported: m.id_token_signing_alg_values_supported,
            id_token_encryption_alg_values_supported: m.id_token_encryption_alg_values_supported,
            id_token_encryption_enc_values_supported: m.id_token_encryption_enc_values_supported,
            userinfo_signing_alg_values_supported: m.userinfo_signing_alg_values_supported,
            userinfo_encryption_alg_values_supported: m.userinfo_encryption_alg_values_supported,
            userinfo_encryption_enc_values_supported: m.userinfo_encryption_enc_values_supported,
            request_object_signing_alg_values_supported: m
                .request_object_signing_alg_values_supported,
            request_object_encryption_alg_values_supported: m
                .request_object_encryption_alg_values_supported,
            request_object_encryption_enc_values_supported: m
                .request_object_encryption_enc_values_supported,
            token_endpoint_auth_methods_supported: m.token_endpoint_auth_methods_supported,
            token_endpoint_auth_signing_alg_values_supported: m
                .token_endpoint_auth_signing_alg_values_supported,
            display_values_supported: m.display_values_supported,
            claim_types_supported: m.claim_types_supported,
            claims_supported: m.claims_supported,
            service_documentation: m.service_documentation,
            claims_locales_supported: m.claims_locales_supported,
            ui_locales_supported: m.ui_locales_supported,
            claims_parameter_supported: m.claims_parameter_supported,
            request_parameter_supported: m.request_parameter_supported,
            request_uri_parameter_supported: m.request_uri_parameter_supported,
            require_request_uri_registration: m.require_request_uri_registration,
            op_policy_uri: m.op_policy_uri,
            op_tos_uri: m.op_tos_uri,
            end_session_endpoint: m.end_session_endpoint,
            check_session_iframe: m.check_session_iframe,
            frontchannel_logout_supported: m.frontchannel_logout_supported,
            frontchannel_logout_session_supported: m.frontchannel_logout_session_supported,
            backchannel_logout_supported: m.backchannel_logout_supported,
            backchannel_logout_session_supported: m.backchannel_logout_session_supported,
        }
    }
}

pub fn routes() -> Router {
    Router::new()
        .push(
            Router::with_path(".well-known/openid-configuration")
                .hoop(ClientCors::new("GET"))
                .get(openid_configuration)
                .options(preflight),
        )
        .push(
            Router::with_path(".well-known/oauth-authorization-server")
                .hoop(ClientCors::new("GET"))
                .get(authorization_server_metadata)
                .options(preflight),
        )
        .push(
            Router::with_path(".well-known/oauth-authorization-server/{**issuer_path}")
                .hoop(ClientCors::new("GET"))
                .get(authorization_server_metadata)
                .options(preflight),
        )
        .push(
            Router::with_path(".well-known/keys")
                .hoop(ClientCors::new("GET"))
                .get(keys_handler)
                .options(preflight),
        )
}

async fn openid_configuration_document(
    service: &OpenIdProviderService,
) -> Result<OpenIdProviderMetadata, AppError> {
    service.discovery_metadata().await
}

#[handler]
async fn openid_configuration(depot: &mut Depot, res: &mut Response) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let metadata = openid_configuration_document(ctx.services().oidc()).await?;
    render_json(
        res,
        StatusCode::OK,
        OpenIdProviderMetadataResponse::from(metadata),
    );
    Ok(())
}

#[handler]
async fn authorization_server_metadata(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let issuer = ctx.services().oidc().issuer()?;
    // RFC 8414 inserts the well-known suffix before the issuer path.
    let requested_path = req.param::<String>("issuer_path").unwrap_or_default();
    if requested_path != issuer.path().trim_matches('/') {
        res.status_code(StatusCode::NOT_FOUND);
        return Ok(());
    }
    let metadata = authorization_server_document(ctx.services().oidc().discovery_metadata().await?);
    render_json(res, StatusCode::OK, metadata);
    Ok(())
}

fn authorization_server_document(oidc: OpenIdProviderMetadata) -> Value {
    let metadata = json!({
        "issuer": oidc.issuer,
        "authorization_endpoint": oidc.authorization_endpoint,
        "token_endpoint": oidc.token_endpoint,
        "pushed_authorization_request_endpoint": oidc.pushed_authorization_request_endpoint,
        "require_pushed_authorization_requests": oidc.require_pushed_authorization_requests,
        "jwks_uri": oidc.jwks_uri,
        "response_types_supported": oidc.response_types_supported,
        "response_modes_supported": oidc.response_modes_supported,
        "grant_types_supported": oidc.grant_types_supported,
        "token_endpoint_auth_methods_supported": oidc.token_endpoint_auth_methods_supported,
        "token_endpoint_auth_signing_alg_values_supported": oidc.token_endpoint_auth_signing_alg_values_supported,
        "revocation_endpoint": oidc.revocation_endpoint,
        "revocation_endpoint_auth_methods_supported": oidc.revocation_endpoint_auth_methods_supported,
        "revocation_endpoint_auth_signing_alg_values_supported": oidc.revocation_endpoint_auth_signing_alg_values_supported,
        "introspection_endpoint": oidc.introspection_endpoint,
        "introspection_endpoint_auth_methods_supported": oidc.introspection_endpoint_auth_methods_supported,
        "introspection_endpoint_auth_signing_alg_values_supported": oidc.introspection_endpoint_auth_signing_alg_values_supported,
        "registration_endpoint": oidc.registration_endpoint,
        "scopes_supported": oidc.scopes_supported,
        "device_authorization_endpoint": oidc.device_authorization_endpoint,
        "code_challenge_methods_supported": oidc.code_challenge_methods_supported,
        "service_documentation": oidc.service_documentation,
        "ui_locales_supported": oidc.ui_locales_supported,
        "op_policy_uri": oidc.op_policy_uri,
        "op_tos_uri": oidc.op_tos_uri
    });
    let mut metadata = metadata;
    if let Some(object) = metadata.as_object_mut() {
        object.retain(|_, value| !value.is_null() && !value.as_array().is_some_and(Vec::is_empty));
    }
    metadata
}

#[handler]
async fn keys_handler(depot: &mut Depot, res: &mut Response) -> JsonWebResult<()> {
    let ctx = app_state(depot)?;
    let key_jwks = ctx.services().key().list_available_jwks().await?;
    let keys: Vec<PublicJwkWire> = key_jwks
        .into_iter()
        .map(|binding| PublicJwkWire::from(binding.jwk))
        .collect();

    let response = JsonWebKeySetResponse { keys };

    render_json(res, StatusCode::OK, response);
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::to_value;
    use url::Url;

    use super::{OpenIdProviderMetadata, OpenIdProviderMetadataResponse};

    #[test]
    fn omits_empty_optional_arrays() {
        let metadata = OpenIdProviderMetadata {
            pushed_authorization_request_endpoint: None,
            require_pushed_authorization_requests: false,
            issuer: Url::parse("https://identity.example.com").unwrap(),
            authorization_endpoint: Url::parse("https://identity.example.com/connect/authorize")
                .unwrap(),
            token_endpoint: Some(Url::parse("https://identity.example.com/connect/token").unwrap()),
            revocation_endpoint: Url::parse("https://identity.example.com/oauth2/revoke").unwrap(),
            introspection_endpoint: Url::parse("https://identity.example.com/oauth2/introspect")
                .unwrap(),
            introspection_endpoint_auth_methods_supported: vec!["client_secret_basic".into()],
            introspection_endpoint_auth_signing_alg_values_supported: vec![],
            revocation_endpoint_auth_methods_supported: vec![],
            revocation_endpoint_auth_signing_alg_values_supported: vec![],
            userinfo_endpoint: None,
            device_authorization_endpoint: None,
            jwks_uri: Url::parse("https://identity.example.com/.well-known/keys").unwrap(),
            registration_endpoint: None,
            scopes_supported: Some(vec![]),
            response_types_supported: vec!["code".to_owned()],
            response_modes_supported: Some(vec![]),
            grant_types_supported: Some(vec![]),
            code_challenge_methods_supported: vec!["S256".to_owned()],
            acr_values_supported: Some(vec![]),
            subject_types_supported: vec!["public".to_owned()],
            id_token_signing_alg_values_supported: vec!["RS256".to_owned()],
            id_token_encryption_alg_values_supported: Some(vec![]),
            id_token_encryption_enc_values_supported: Some(vec![]),
            userinfo_signing_alg_values_supported: Some(vec![]),
            userinfo_encryption_alg_values_supported: Some(vec![]),
            userinfo_encryption_enc_values_supported: Some(vec![]),
            request_object_signing_alg_values_supported: Some(vec![]),
            request_object_encryption_alg_values_supported: Some(vec![]),
            request_object_encryption_enc_values_supported: Some(vec![]),
            token_endpoint_auth_methods_supported: Some(vec![]),
            token_endpoint_auth_signing_alg_values_supported: Some(vec![]),
            display_values_supported: Some(vec![]),
            claim_types_supported: Some(vec![]),
            claims_supported: Some(vec![]),
            service_documentation: None,
            claims_locales_supported: Some(vec![]),
            ui_locales_supported: Some(vec![]),
            claims_parameter_supported: false,
            request_parameter_supported: false,
            request_uri_parameter_supported: true,
            require_request_uri_registration: false,
            op_policy_uri: None,
            op_tos_uri: None,
            end_session_endpoint: None,
            check_session_iframe: None,
            frontchannel_logout_supported: None,
            frontchannel_logout_session_supported: None,
            backchannel_logout_supported: None,
            backchannel_logout_session_supported: None,
        };

        let value = to_value(OpenIdProviderMetadataResponse::from(metadata)).unwrap();

        assert!(value.get("token_endpoint_auth_methods_supported").is_none());
        assert!(value.get("claims_supported").is_none());
        assert!(value.get("scopes_supported").is_none());
    }
}
