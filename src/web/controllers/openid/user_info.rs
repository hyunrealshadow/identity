use std::borrow::Cow;

use http::{HeaderMap, HeaderValue, StatusCode, header};
use identity_application::openid_connect::{dto::UserInfoClaims, user_info::TokenClaims};
use salvo::{Depot, Request, Response, handler, handler::HoopedHandler, writing::Text};
use serde::Deserialize;
use uuid::Uuid;

use crate::controllers::oauth2::{
    error::{Rfc6749Error, protocol_error},
    pipeline::{Endpoint, Extract, RequireState, take},
};
use crate::{
    application::error::{
        AppError, ErrorCode,
        codes::openid_connect::{self, OpenIdConnectErrorCode},
        kind::ErrorKind,
    },
    bearer::{BearerError, bearer_token},
    controllers::response::{AppResponse, app_state, insert_no_store_headers, json_response},
};

#[derive(Debug, Deserialize)]
struct UserInfoForm {
    access_token: Option<String>,
}

struct AccessToken(String);

struct UserInfoContext {
    client_id: Uuid,
    claims: UserInfoClaims,
}

pub fn get_endpoint() -> HoopedHandler {
    Endpoint::new("userinfo")
        .action("state", RequireState::<UserinfoWebError>::new())
        .action("read_bearer", read_bearer)
        .action("validate_token", validate_token)
        .action("load_claims", load_claims)
        .finish("protect_response", protect_response)
}

pub fn post_endpoint() -> HoopedHandler {
    Endpoint::new("userinfo")
        .action("state", RequireState::<UserinfoWebError>::new())
        .action(
            "parse_form",
            Extract::<UserInfoForm, UserinfoWebError>::form(),
        )
        .action("read_bearer", read_post_bearer)
        .action("validate_token", validate_token)
        .action("load_claims", load_claims)
        .finish("protect_response", protect_response)
}

#[handler]
async fn read_bearer(depot: &mut Depot, req: &mut Request) -> Result<(), UserinfoWebError> {
    depot.insert_typed(AccessToken(
        bearer_token(req.headers())
            .map_err(bearer_error)?
            .to_owned(),
    ));
    Ok(())
}

#[handler]
async fn read_post_bearer(depot: &mut Depot, req: &mut Request) -> Result<(), UserinfoWebError> {
    let form: UserInfoForm = take(depot)?;
    let token = match bearer_token(req.headers()) {
        Ok(token) => token.to_owned(),
        Err(BearerError::Missing) => form
            .access_token
            .ok_or_else(|| openid_connect::error::AccessTokenRequired.into_error())?,
        Err(error) => return Err(bearer_error(error).into()),
    };
    depot.insert_typed(AccessToken(token));
    Ok(())
}

fn bearer_error(error: BearerError) -> AppError {
    match error {
        BearerError::Missing => openid_connect::error::AuthorizationHeaderRequired.into(),
        BearerError::Scheme => openid_connect::error::BearerSchemeInvalid.into(),
        BearerError::Empty => openid_connect::error::AccessTokenRequired.into(),
    }
}

#[handler]
async fn validate_token(depot: &mut Depot) -> Result<(), UserinfoWebError> {
    let ctx = app_state(depot)?;
    let token = take::<AccessToken>(depot)?.0;
    let claims = ctx
        .services()
        .user_info()
        .validate_access_token(&token)
        .await?;
    if !claims.audience.iter().any(|audience| {
        *audience == identity_domain::openid_connect::identifier::client_id(claims.client_oid)
    }) {
        return Err(openid_connect::error::InvalidToken.into_error().into());
    }
    depot.insert_typed(claims);
    Ok(())
}

#[handler]
async fn load_claims(depot: &mut Depot) -> Result<(), UserinfoWebError> {
    let ctx = app_state(depot)?;
    let token: TokenClaims = take(depot)?;
    let claims = ctx
        .services()
        .user_info()
        .get_user_info(
            token.user_oid,
            token.client_oid,
            &token.scope,
            token.claims.as_ref(),
        )
        .await?;
    depot.insert_typed(UserInfoContext {
        client_id: token.client_oid,
        claims,
    });
    Ok(())
}

#[handler]
async fn protect_response(depot: &mut Depot) -> Result<AppResponse, UserinfoWebError> {
    let ctx = app_state(depot)?;
    let input: UserInfoContext = take(depot)?;
    let service = ctx.services().user_info();
    let signed = service
        .sign_user_info(input.client_id, &input.claims)
        .await?;
    if let Some(encrypted) = service
        .encrypt_user_info(input.client_id, &input.claims, signed.as_deref())
        .await?
    {
        return Ok(AppResponse(build_jose_response(encrypted)));
    }
    if let Some(signed) = signed {
        return Ok(AppResponse(build_jwt_response(signed)));
    }
    Ok(AppResponse(build_success_response(input.claims)))
}

fn build_success_response(claims: UserInfoClaims) -> Response {
    let mut response = json_response(StatusCode::OK, claims);
    insert_no_store_headers(&mut response);
    response
}

fn build_jose_response(token: String) -> Response {
    build_token_response(token, "application/jose")
}

fn build_jwt_response(token: String) -> Response {
    build_token_response(token, "application/jwt")
}

fn build_token_response(token: String, content_type: &'static str) -> Response {
    let mut response = Response::new();
    response.status_code(StatusCode::OK);
    response.render(Text::Plain(token));
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    insert_no_store_headers(&mut response);
    response
}

fn oidc_code_to_rfc6750(code: OpenIdConnectErrorCode) -> &'static str {
    match code {
        OpenIdConnectErrorCode::InvalidToken => "invalid_token",
        OpenIdConnectErrorCode::InsufficientScope => "insufficient_scope",
        OpenIdConnectErrorCode::UserNotFound
        | OpenIdConnectErrorCode::PostLogoutRedirectUriNotRegistered
        | OpenIdConnectErrorCode::IdTokenHintIssuerInvalid
        | OpenIdConnectErrorCode::PostLogoutRedirectUriInvalid
        | OpenIdConnectErrorCode::LogoutClientRequired
        | OpenIdConnectErrorCode::LogoutClientInvalid
        | OpenIdConnectErrorCode::LogoutClientLookupFailed
        | OpenIdConnectErrorCode::LogoutClientNotFound
        | OpenIdConnectErrorCode::IdTokenHintInvalid
        | OpenIdConnectErrorCode::IdTokenHintRequired
        | OpenIdConnectErrorCode::BearerSchemeInvalid
        | OpenIdConnectErrorCode::AuthorizationHeaderRequired
        | OpenIdConnectErrorCode::AccessTokenRequired => "invalid_request",
    }
}

/// Map an OIDC `AppError` to an RFC 6750 §3.1 `error` value.
///
/// Unlike the previous `error.kind()`-based mapping, this preserves the
/// specific error code so each failure surfaces its own Fluent message.
fn userinfo_rfc_error_code(error: &AppError) -> &'static str {
    match error.error_code() {
        ErrorCode::OpenIdConnect(code) => oidc_code_to_rfc6750(code),
        _ => match error.kind() {
            ErrorKind::Unauthorized => "invalid_token",
            ErrorKind::Forbidden => "insufficient_scope",
            _ => "invalid_request",
        },
    }
}

fn userinfo_error_status(error: &AppError) -> StatusCode {
    match error.kind() {
        ErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
        ErrorKind::Forbidden => StatusCode::FORBIDDEN,
        ErrorKind::NotFound => StatusCode::NOT_FOUND,
        ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        // Bearer/header/access_token validation errors are 400 per RFC 6750.
        _ => StatusCode::BAD_REQUEST,
    }
}

protocol_error! {
    /// UserInfo endpoint error wrapper: RFC 6750 §3.1 JSON with a
    /// `WWW-Authenticate` challenge.
    pub struct UserinfoWebError;
}

impl Rfc6749Error for UserinfoWebError {
    const LOG_MESSAGE: &'static str = "userinfo request failed";

    fn app_error(&self) -> &AppError {
        &self.0
    }

    fn rfc6749_error_code(&self) -> Cow<'static, str> {
        Cow::Borrowed(userinfo_rfc_error_code(&self.0))
    }

    fn rfc6749_status(&self) -> StatusCode {
        userinfo_error_status(&self.0)
    }

    fn challenge(&self, _headers: &HeaderMap) -> Option<HeaderValue> {
        HeaderValue::from_str(&format!("Bearer error=\"{}\"", self.rfc6749_error_code())).ok()
    }
}
