use identity_domain::{auth::SessionOid, openid_connect::ClientAssertionType};

use crate::{
    error::{codes::token, kind::ErrorKind},
    openid_connect::session::OIDC_SID_PROTECTION_PURPOSE,
};

use super::*;

impl TokenService {
    pub(super) async fn protected_session_id(
        &self,
        session_oid: SessionOid,
        existing: Option<&str>,
    ) -> Result<String, AppError> {
        if let Some(existing) = existing {
            return Ok(existing.to_string());
        }

        self.data_protector
            .protect(
                OIDC_SID_PROTECTION_PURPOSE,
                Uuid::from(session_oid).as_bytes(),
            )
            .await
            .map_err(token::error::DeserializeCodeFailed::map_source())
    }
}

pub(crate) fn resolve_client_id(
    client_id: Option<String>,
    client_assertion_type: Option<ClientAssertionType>,
    client_assertion: Option<&str>,
) -> Result<String, AppError> {
    if let Some(client_id) = client_id {
        return Ok(client_id);
    }

    if client_assertion_type == Some(ClientAssertionType::JwtBearer)
        && let Some(assertion) = client_assertion
    {
        return client_id_from_assertion(assertion);
    }

    Err(token::error::ClientIdRequired.into_error())
}

/// Bounded outcome/reason categories for issuance result events. The numeric
/// error code carries the specific cause; free-form error text never becomes a
/// metric or event name.
pub(super) fn issuance_result(error: &AppError) -> (&'static str, &'static str) {
    match error.kind() {
        ErrorKind::Internal => ("failure", "system_error"),
        ErrorKind::Unauthorized => ("rejected", "client_authentication"),
        ErrorKind::Forbidden => ("rejected", "forbidden"),
        ErrorKind::Conflict => ("rejected", "grant_conflict"),
        ErrorKind::Gone => ("rejected", "grant_expired"),
        ErrorKind::Validation => ("rejected", "invalid_grant"),
        ErrorKind::NotFound => ("rejected", "not_found"),
        ErrorKind::RateLimit => ("rejected", "rate_limited"),
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::openid_connect::ClientAssertionType;
    use serde_json::{Value, json};

    use super::*;

    fn unsigned_assertion(payload: Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let payload = URL_SAFE_NO_PAD.encode(payload.to_string());
        format!("{header}.{payload}.")
    }

    #[test]
    fn resolve_client_id_uses_request_client_id_first() {
        let assertion = unsigned_assertion(json!({"sub": "assertion-client"}));

        let client_id = resolve_client_id(
            Some("request-client".to_owned()),
            Some(ClientAssertionType::JwtBearer),
            Some(&assertion),
        )
        .unwrap();

        assert_eq!(client_id, "request-client");
    }

    #[test]
    fn resolve_client_id_extracts_jwt_bearer_assertion_subject() {
        let assertion = unsigned_assertion(json!({
            "iss": "assertion-client",
            "sub": "assertion-client"
        }));

        let client_id =
            resolve_client_id(None, Some(ClientAssertionType::JwtBearer), Some(&assertion))
                .unwrap();

        assert_eq!(client_id, "assertion-client");
    }
}
