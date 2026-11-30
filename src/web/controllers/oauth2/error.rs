use std::borrow::Cow;

use http::{HeaderMap, HeaderValue, StatusCode, header};
use identity_application::error::{AppError, kind::ErrorKind};
use salvo::Response;
use serde::Serialize;

use crate::{
    controllers::response::{insert_no_store_headers, json_response},
    error::{RequestMessages, log_app_error},
};

/// Opt-in error projection at OAuth protocol boundaries. Each endpoint owns
/// its error-code policy; application errors do not implement this trait.
pub(in crate::controllers) trait Rfc6749Error {
    /// What failed, for the diagnostic log.
    const LOG_MESSAGE: &'static str;

    fn app_error(&self) -> &AppError;

    fn rfc6749_error_code(&self) -> Cow<'static, str>;

    fn rfc6749_status(&self) -> StatusCode {
        if self.app_error().kind() == ErrorKind::Internal {
            StatusCode::INTERNAL_SERVER_ERROR
        } else if self.rfc6749_error_code() == "invalid_client" {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::BAD_REQUEST
        }
    }

    /// `WWW-Authenticate` challenge of the response to a request with `headers`.
    fn challenge(&self, _headers: &HeaderMap) -> Option<HeaderValue> {
        None
    }
}

/// Challenge for a client that failed to authenticate through the
/// `Authorization` header (RFC 6749 §5.2).
pub(in crate::controllers) fn basic_challenge(
    error: &impl Rfc6749Error,
    headers: &HeaderMap,
    challenge: &'static str,
) -> Option<HeaderValue> {
    (error.rfc6749_status() == StatusCode::UNAUTHORIZED
        && headers.contains_key(header::AUTHORIZATION))
    .then(|| HeaderValue::from_static(challenge))
}

#[derive(Serialize)]
struct ProtocolErrorBody {
    error: Cow<'static, str>,
    error_description: String,
}

/// Log `error` and build its `{ "error", "error_description" }` JSON response,
/// independent of the `Accept` header. The description is the localized message
/// of the specific application error.
pub(in crate::controllers) fn protocol_error_response<E: Rfc6749Error>(
    error: &E,
    messages: &RequestMessages,
    headers: &HeaderMap,
) -> Response {
    log_app_error(error.app_error(), E::LOG_MESSAGE);
    let mut response = json_response(
        error.rfc6749_status(),
        ProtocolErrorBody {
            error: error.rfc6749_error_code(),
            error_description: messages.error(error.app_error()),
        },
    );
    insert_no_store_headers(&mut response);
    if let Some(challenge) = error.challenge(headers) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

/// Implement `Writer` for an [`Rfc6749Error`].
macro_rules! write_protocol_error {
    ($error:ty) => {
        #[salvo::async_trait]
        impl salvo::Writer for $error {
            async fn write(
                self,
                req: &mut salvo::Request,
                depot: &mut salvo::Depot,
                res: &mut salvo::Response,
            ) {
                let messages = $crate::error::RequestMessages::from_request(depot, req.headers());
                *res = $crate::controllers::oauth2::error::protocol_error_response(
                    &self,
                    &messages,
                    req.headers(),
                );
            }
        }
    };
}

/// Declare the error wrapper of one protocol endpoint. Its policy is its
/// [`Rfc6749Error`] implementation.
macro_rules! protocol_error {
    ($(#[$meta:meta])* $vis:vis struct $name:ident;) => {
        $(#[$meta])*
        $vis struct $name(pub identity_application::error::AppError);

        impl From<identity_application::error::AppError> for $name {
            fn from(error: identity_application::error::AppError) -> Self {
                Self(error)
            }
        }

        $crate::controllers::oauth2::error::write_protocol_error!($name);
    };
}

pub(in crate::controllers) use {protocol_error, write_protocol_error};
