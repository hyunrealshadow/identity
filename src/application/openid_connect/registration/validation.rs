use std::str::FromStr;

use serde_json::from_slice;
use url::Url;

use crate::{
    application::error::{AppError, codes::registration},
    client::{MAX_REDIRECT_URIS, MAX_URI_LENGTH},
    domain::{
        client::{GrantType, OpenIdConnectClientPlatformType},
        key::{JwaEncryptionAlgorithm, JwaSigningAlgorithm, JwsAlgorithm},
        oauth_grant::ResponseType,
        protocol::{TokenEndpointAuthMethod, claim::StandardScopes},
    },
    openid_connect::{
        jose::{
            REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS, REQUEST_OBJECT_ENCRYPTION_ALGORITHMS,
        },
        registration::DynamicClientRegistrationRequest,
        remote::{
            DEFAULT_REMOTE_DOCUMENT_MAX_BYTES, RemoteDocumentFetcher, validate_https_public_url,
        },
    },
};

pub(super) fn parse_metadata_value<T: FromStr>(
    _field: &'static str,
    value: Option<&str>,
) -> Result<Option<T>, AppError> {
    value
        .map(|value| {
            value
                .parse()
                .map_err(|_| registration::error::InvalidClientMetadata.into_error())
        })
        .transpose()
}

pub(super) fn parse_metadata_values<T: FromStr>(
    _field: &'static str,
    values: Option<&[String]>,
) -> Result<Option<Vec<T>>, AppError> {
    values
        .map(|values| {
            values
                .iter()
                .map(|value| {
                    value
                        .parse()
                        .map_err(|_| registration::error::InvalidClientMetadata.into_error())
                })
                .collect()
        })
        .transpose()
}

/// RFC 7591 §2 / OIDC Registration §2 default: the code flow only.
pub(super) fn default_response_types() -> Vec<ResponseType> {
    vec![ResponseType::Code]
}

/// Every registered response type must be backed by the grants it uses:
/// `code` needs `authorization_code`, implicit and hybrid response types need
/// `implicit` (hybrid needs both). Inconsistent registrations are rejected so a
/// client cannot register a response type whose grant it never allows.
pub(super) fn validate_grant_response_type_consistency(
    response_types: &[ResponseType],
    grant_types: &[GrantType],
) -> Result<(), AppError> {
    let inconsistent = response_types.iter().any(|response_type| {
        response_type
            .required_grants()
            .iter()
            .any(|grant| !grant_types.contains(grant))
    });

    if inconsistent {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }

    Ok(())
}

pub(super) fn parse_application_type(
    value: Option<&str>,
) -> Result<OpenIdConnectClientPlatformType, AppError> {
    let application_type = value.unwrap_or("web");
    application_type.parse().map_err(|error| {
        registration::error::UnsupportedApplicationType::new(application_type).with_source(error)
    })
}

pub(super) fn split_scope(value: Option<&str>) -> Vec<String> {
    value.map_or_else(default_scopes, |scope| {
        scope.split_whitespace().map(str::to_owned).collect()
    })
}

pub(super) fn reject_none_algorithm(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), AppError> {
    if value == Some("none") && !cfg!(feature = "allow-none-alg") {
        return Err(registration::error::NoneNotSupported::new(field).into_error());
    }
    Ok(())
}

pub(super) fn validate_response_signing_algorithm(
    _field: &'static str,
    value: Option<&str>,
    allow_none: bool,
) -> Result<(), AppError> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.parse::<JwaSigningAlgorithm>().is_ok()
        || (allow_none && value == "none" && cfg!(feature = "allow-none-alg"))
    {
        return Ok(());
    }
    Err(registration::error::InvalidClientMetadata.into_error())
}

pub(super) fn validate_response_encryption_algorithm(
    _field: &'static str,
    value: Option<&str>,
) -> Result<(), AppError> {
    if value.is_some_and(|value| {
        !matches!(
            value,
            "RSA-OAEP" | "RSA-OAEP-256" | "ECDH-ES" | "ECDH-ES+A128KW" | "ECDH-ES+A256KW"
        )
    }) {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    Ok(())
}

pub(super) fn validate_request_object_encryption(
    alg: Option<&str>,
    enc: Option<&str>,
) -> Result<(), AppError> {
    let invalid_field = alg
        .filter(|value| !REQUEST_OBJECT_ENCRYPTION_ALGORITHMS.contains(value))
        .map(|_| "request_object_encryption_alg")
        .or_else(|| {
            enc.filter(|value| !REQUEST_OBJECT_CONTENT_ENCRYPTION_ALGORITHMS.contains(value))
                .map(|_| "request_object_encryption_enc")
        })
        .or_else(|| (enc.is_some() && alg.is_none()).then_some("request_object_encryption_alg"))
        .or_else(|| {
            (enc.is_some() && alg.is_some_and(is_hpke_integrated))
                .then_some("request_object_encryption_enc")
        });

    if invalid_field.is_some() {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }

    Ok(())
}

/// HPKE Integrated Encryption carries no "enc" (draft-ietf-jose-hpke-encrypt-22,
/// Section 5), so a client cannot register one beside it.
fn is_hpke_integrated(alg: &str) -> bool {
    alg.parse::<JwaEncryptionAlgorithm>()
        .is_ok_and(JwaEncryptionAlgorithm::is_hpke_integrated)
}

pub(super) fn validate_request_object_signing(value: Option<&str>) -> Result<(), AppError> {
    reject_none_algorithm("request_object_signing_alg", value)?;
    if value.is_some_and(|value| value != "none" && value.parse::<JwaSigningAlgorithm>().is_err()) {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }

    Ok(())
}

pub(super) fn validate_initiate_login_uri(value: Option<&Url>) -> Result<(), AppError> {
    let Some(uri) = value else {
        return Ok(());
    };

    if uri.scheme() != "https" {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }

    Ok(())
}

pub(super) async fn validate_sector_identifier_uri(
    remote_fetcher: &dyn RemoteDocumentFetcher,
    sector_identifier_uri: Option<&Url>,
    redirect_uris: &[String],
) -> Result<(), AppError> {
    let Some(sector_identifier_uri) = sector_identifier_uri else {
        return Ok(());
    };

    let sector_redirect_uris =
        fetch_sector_redirect_uris(remote_fetcher, sector_identifier_uri).await?;
    if sector_redirect_uris_include_registered_redirects(&sector_redirect_uris, redirect_uris) {
        Ok(())
    } else {
        Err(registration::error::InvalidClientMetadata.into_error())
    }
}

/// Load a sector identifier document: a JSON array of redirect URIs served
/// over public HTTPS.
pub(crate) async fn fetch_sector_redirect_uris(
    remote_fetcher: &dyn RemoteDocumentFetcher,
    sector_identifier_uri: &Url,
) -> Result<Vec<String>, AppError> {
    let body = remote_fetcher
        .fetch_https_public_document(sector_identifier_uri, DEFAULT_REMOTE_DOCUMENT_MAX_BYTES)
        .await
        .map_err(registration::error::InvalidClientMetadata::map_source())?;

    from_slice::<Vec<String>>(&body)
        .map_err(registration::error::InvalidClientMetadata::map_source())
}

pub(crate) fn sector_redirect_uris_include_registered_redirects(
    sector_redirect_uris: &[String],
    redirect_uris: &[String],
) -> bool {
    redirect_uris
        .iter()
        .all(|redirect_uri| sector_redirect_uris.iter().any(|uri| uri == redirect_uri))
}

fn default_scopes() -> Vec<String> {
    #[cfg(feature = "oidc-conformance")]
    return vec![
        StandardScopes::OPENID.to_owned(),
        StandardScopes::PROFILE.to_owned(),
        StandardScopes::EMAIL.to_owned(),
        StandardScopes::ADDRESS.to_owned(),
        StandardScopes::PHONE.to_owned(),
        StandardScopes::OFFLINE_ACCESS.to_owned(),
    ];

    #[cfg(not(feature = "oidc-conformance"))]
    vec![StandardScopes::OPENID.to_owned()]
}

/// Redirect and post-logout targets the application type may register.
pub(super) fn validate_redirect_uris(
    request: &DynamicClientRegistrationRequest,
    grant_types: &[GrantType],
) -> Result<OpenIdConnectClientPlatformType, AppError> {
    // `redirect_uris` is only meaningful for clients that use a redirect
    // based flow; a device-only client registers without one (RFC 7591 §2
    // requires it for authorization code clients, RFC 8628 has no redirect).
    let uses_redirect_flow = grant_types
        .iter()
        .any(|grant| matches!(grant, GrantType::AuthorizationCode | GrantType::Implicit));
    if request.redirect_uris.is_empty() && uses_redirect_flow {
        return Err(registration::error::RedirectUrisRequired.into_error());
    }
    if request.redirect_uris.len() > MAX_REDIRECT_URIS {
        return Err(registration::error::InvalidRedirectUri.into_error());
    }
    let parsed_redirect_uris = request
        .redirect_uris
        .iter()
        .map(|raw| {
            if raw.len() > MAX_URI_LENGTH {
                return Err(registration::error::InvalidRedirectUri.into_error());
            }
            Url::parse(raw).map_err(registration::error::InvalidRedirectUri::map_source())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if parsed_redirect_uris
        .iter()
        .any(|uri| uri.fragment().is_some())
    {
        return Err(registration::error::InvalidRedirectUri.into_error());
    }

    let platform = parse_application_type(request.application_type.as_deref())?;
    if parsed_redirect_uris
        .iter()
        .any(|uri| !platform.allows_redirect_uri_scheme(uri))
    {
        return Err(registration::error::InvalidRedirectUri.into_error());
    }
    if request
        .post_logout_redirect_uris
        .as_deref()
        .is_some_and(|uris| {
            uris.len() > MAX_REDIRECT_URIS
                || uris.iter().any(|uri| {
                    uri.as_str().len() > MAX_URI_LENGTH
                        || uri.fragment().is_some()
                        || !platform.allows_redirect_uri_scheme(uri)
                })
        })
    {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    Ok(platform)
}

pub(super) fn validate_session_metadata(
    request: &DynamicClientRegistrationRequest,
) -> Result<(), AppError> {
    if let Some(uri) = request.backchannel_logout_uri.as_ref()
        && (!uri.username().is_empty()
            || uri.password().is_some()
            || uri.fragment().is_some()
            || validate_https_public_url(uri).is_err())
    {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    if request.default_max_age.is_some_and(|value| value < 0) {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    if request.frontchannel_logout_session_required == Some(true)
        && request.frontchannel_logout_uri.is_none()
    {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    if request.backchannel_logout_session_required == Some(true)
        && request.backchannel_logout_uri.is_none()
    {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    Ok(())
}

pub(super) fn validate_algorithms(
    request: &DynamicClientRegistrationRequest,
    response_types: &[ResponseType],
    token_auth_method: TokenEndpointAuthMethod,
) -> Result<(), AppError> {
    for (alg, enc) in [
        (
            request.id_token_encrypted_response_alg.as_deref(),
            request.id_token_encrypted_response_enc.as_deref(),
        ),
        (
            request.userinfo_encrypted_response_alg.as_deref(),
            request.userinfo_encrypted_response_enc.as_deref(),
        ),
    ] {
        if enc.is_some() && (alg.is_none() || alg.is_some_and(is_hpke_integrated)) {
            return Err(registration::error::InvalidClientMetadata.into_error());
        }
    }
    for (field, value) in [
        (
            "userinfo_signed_response_alg",
            request.userinfo_signed_response_alg.as_deref(),
        ),
        (
            "id_token_encrypted_response_alg",
            request.id_token_encrypted_response_alg.as_deref(),
        ),
        (
            "token_endpoint_auth_signing_alg",
            request.token_endpoint_auth_signing_alg.as_deref(),
        ),
    ] {
        reject_none_algorithm(field, value)?;
    }
    let auth_signing_alg = request
        .token_endpoint_auth_signing_alg
        .as_deref()
        .map(str::parse::<JwsAlgorithm>)
        .transpose()
        .map_err(|_| registration::error::InvalidClientMetadata.into_error())?;
    if auth_signing_alg.is_some_and(|alg| {
        !matches!(
            (token_auth_method, alg),
            (
                TokenEndpointAuthMethod::ClientSecretJwt,
                JwsAlgorithm::Hs256 | JwsAlgorithm::Hs384 | JwsAlgorithm::Hs512
            ) | (
                TokenEndpointAuthMethod::PrivateKeyJwt,
                JwsAlgorithm::Asymmetric(_)
            )
        )
    }) {
        return Err(registration::error::InvalidClientMetadata.into_error());
    }
    reject_none_algorithm(
        "id_token_signed_response_alg",
        request.id_token_signed_response_alg.as_deref(),
    )?;
    validate_response_signing_algorithm(
        "id_token_signed_response_alg",
        request.id_token_signed_response_alg.as_deref(),
        !response_types.iter().any(ResponseType::includes_id_token),
    )?;
    validate_response_signing_algorithm(
        "userinfo_signed_response_alg",
        request.userinfo_signed_response_alg.as_deref(),
        false,
    )?;
    validate_response_encryption_algorithm(
        "id_token_encrypted_response_alg",
        request.id_token_encrypted_response_alg.as_deref(),
    )?;
    validate_response_encryption_algorithm(
        "userinfo_encrypted_response_alg",
        request.userinfo_encrypted_response_alg.as_deref(),
    )?;
    for (field, value) in [
        (
            "id_token_encrypted_response_alg",
            request.id_token_encrypted_response_alg.as_deref(),
        ),
        (
            "id_token_encrypted_response_enc",
            request.id_token_encrypted_response_enc.as_deref(),
        ),
        (
            "userinfo_signed_response_alg",
            request.userinfo_signed_response_alg.as_deref(),
        ),
        (
            "userinfo_encrypted_response_alg",
            request.userinfo_encrypted_response_alg.as_deref(),
        ),
        (
            "userinfo_encrypted_response_enc",
            request.userinfo_encrypted_response_enc.as_deref(),
        ),
        (
            "token_endpoint_auth_signing_alg",
            request.token_endpoint_auth_signing_alg.as_deref(),
        ),
    ] {
        reject_none_algorithm(field, value)?;
    }
    validate_request_object_signing(request.request_object_signing_alg.as_deref())?;
    validate_request_object_encryption(
        request.request_object_encryption_alg.as_deref(),
        request.request_object_encryption_enc.as_deref(),
    )?;
    Ok(())
}
