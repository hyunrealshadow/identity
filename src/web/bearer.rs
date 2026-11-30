//! Bearer credentials of the `Authorization` header (RFC 6750).

use http::{HeaderMap, header};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BearerError {
    /// No readable `Authorization` header.
    Missing,
    /// Another authentication scheme.
    Scheme,
    /// The Bearer scheme without a token.
    Empty,
}

/// The Bearer token of a request. The scheme is case-insensitive (RFC 9110
/// §11.1).
pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<&str, BearerError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(BearerError::Missing)?;
    let (scheme, token) = value.split_once(' ').unwrap_or((value, ""));
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(BearerError::Scheme);
    }
    Some(token.trim())
        .filter(|token| !token.is_empty())
        .ok_or(BearerError::Empty)
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, header};

    use super::{BearerError, bearer_token};

    #[test]
    fn reads_the_token_of_a_case_insensitive_bearer_scheme() {
        for (value, expected) in [
            ("Bearer token-value", Ok("token-value")),
            ("bearer token-value", Ok("token-value")),
            ("Bearer ", Err(BearerError::Empty)),
            ("Bearer", Err(BearerError::Empty)),
            ("Basic credentials", Err(BearerError::Scheme)),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(bearer_token(&headers), expected, "{value}");
        }
        assert_eq!(bearer_token(&HeaderMap::new()), Err(BearerError::Missing));
    }
}
