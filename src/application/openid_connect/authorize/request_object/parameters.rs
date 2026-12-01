//! Request Object claim validation, precedence, and authorization parameter merging.

use super::super::AuthorizationRequestParams;
use super::super::AuthorizeService;
use crate::error::codes::common;
use crate::error::{AppError, codes::authorize};
use crate::openid_connect::jwt_checks::numeric_date;
use identity_domain::openid_connect::{
    ClaimRequestMap,
    model::{authorization_request::ClaimsRequest, claim::JwtClaimNames},
};
use jiff::Timestamp;
use serde_json::{Value, from_str};
use url::Url;

impl AuthorizeService {
    pub(in super::super) fn merge_request_object_params(
        mut params: AuthorizationRequestParams,
        payload: &Value,
    ) -> Result<AuthorizationRequestParams, AppError> {
        if let Some(value) = payload
            .get("response_type")
            .and_then(|value| value.as_str())
        {
            params.response_type = value.to_string();
        }
        if let Some(value) = payload
            .get("response_mode")
            .and_then(|value| value.as_str())
        {
            params.response_mode = Some(value.to_string());
        }
        if let Some(value) = payload.get("client_id").and_then(|value| value.as_str()) {
            params.client_id = value.to_string();
        }
        if let Some(value) = payload.get("redirect_uri").and_then(|value| value.as_str()) {
            params.redirect_uri = value.to_string();
        }
        if let Some(value) = payload.get("scope").and_then(|value| value.as_str()) {
            params.scope = value.to_string();
        }
        if let Some(value) = payload.get("resource") {
            params.resources = match value {
                Value::String(uri) => vec![uri.clone()],
                Value::Array(values) if !values.is_empty() => values
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| common::error::InvalidTarget.into_error())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                _ => {
                    return Err(common::error::InvalidTarget.into_error());
                }
            };
        }
        if let Some(value) = payload.get("state").and_then(|value| value.as_str()) {
            params.state = value.to_string();
        }
        if let Some(value) = payload.get("nonce").and_then(|value| value.as_str()) {
            params.nonce = Some(value.to_string());
        }
        if let Some(value) = payload.get("login_hint").and_then(|value| value.as_str()) {
            params.login_hint = Some(value.to_string());
        }
        if let Some(value) = payload.get("display").and_then(|value| value.as_str()) {
            params.display = Some(value.to_string());
        }
        if let Some(value) = payload.get("prompt").and_then(|value| value.as_str()) {
            params.prompt = Some(value.to_string());
        }
        if let Some(value) = payload.get("max_age")
            && let Some(value) = value.as_i64()
        {
            params.max_age = Some(value.to_string());
        }
        if let Some(value) = payload.get("ui_locales").and_then(|value| value.as_str()) {
            params.ui_locales = Some(value.to_string());
        }
        if let Some(value) = payload
            .get("claims_locales")
            .and_then(|value| value.as_str())
        {
            params.claims_locales = Some(value.to_string());
        }
        if let Some(value) = payload
            .get("id_token_hint")
            .and_then(|value| value.as_str())
        {
            params.id_token_hint = Some(value.to_string());
        }
        if let Some(value) = payload.get("acr_values").and_then(|value| value.as_str()) {
            params.acr_values = Some(value.to_string());
        }
        if let Some(value) = payload.get("claims") {
            params.claims = Some(value.to_string());
        }
        if let Some(value) = payload
            .get("code_challenge")
            .and_then(|value| value.as_str())
        {
            params.code_challenge = Some(value.to_string());
        }
        if let Some(value) = payload
            .get("code_challenge_method")
            .and_then(|value| value.as_str())
        {
            params.code_challenge_method = Some(value.to_string());
        }

        Ok(params)
    }

    pub(in super::super) fn validate_request_object_claims(
        params: &AuthorizationRequestParams,
        payload: &Value,
        issuer: &Url,
    ) -> Result<(), AppError> {
        Self::validate_required_request_object_field(
            payload,
            "response_type",
            params.response_type.as_str(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "response_mode",
            params.response_mode.as_deref(),
        )?;
        Self::validate_required_request_object_field(
            payload,
            "client_id",
            params.client_id.as_str(),
        )?;
        // Per OIDCC-6.1, request object values supersede query parameters.
        // For redirect_uri, we do NOT reject mismatches — the request object's
        // redirect_uri will override the query param during merge.
        // This allows the request object to specify the authoritative redirect_uri.
        Self::validate_required_request_object_field(payload, "scope", params.scope.as_str())?;
        Self::validate_required_request_object_field(payload, "state", params.state.as_str())?;
        Self::validate_optional_request_object_field(payload, "nonce", params.nonce.as_deref())?;
        Self::validate_optional_request_object_field(
            payload,
            "display",
            params.display.as_deref(),
        )?;
        Self::validate_optional_request_object_field(payload, "prompt", params.prompt.as_deref())?;
        Self::validate_optional_numeric_request_object_field(
            payload,
            "max_age",
            params.max_age.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "ui_locales",
            params.ui_locales.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "claims_locales",
            params.claims_locales.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "id_token_hint",
            params.id_token_hint.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "login_hint",
            params.login_hint.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "acr_values",
            params.acr_values.as_deref(),
        )?;
        Self::validate_optional_json_request_object_field(
            payload,
            "claims",
            params.claims.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "code_challenge",
            params.code_challenge.as_deref(),
        )?;
        Self::validate_optional_request_object_field(
            payload,
            "code_challenge_method",
            params.code_challenge_method.as_deref(),
        )?;

        if let Some(iss) = payload
            .get(JwtClaimNames::ISS)
            .and_then(|value| value.as_str())
            && iss != params.client_id
        {
            return Err(authorize::error::RequestObjectIssMismatch.into_error());
        }

        if let Some(aud) = payload.get(JwtClaimNames::AUD) {
            let issuer_value = issuer.as_str();
            let matches = aud
                .as_str()
                .map(|value| value == issuer_value)
                .unwrap_or_else(|| {
                    aud.as_array()
                        .map(|values| {
                            values
                                .iter()
                                .filter_map(|value| value.as_str())
                                .any(|value| value == issuer_value)
                        })
                        .unwrap_or(false)
                });

            if !matches {
                return Err(authorize::error::RequestObjectAudMismatch.into_error());
            }
        }

        let now = Timestamp::now().as_second();
        if let Some(raw_exp) = payload.get(JwtClaimNames::EXP) {
            let exp = numeric_date(raw_exp)
                .ok_or_else(|| authorize::error::RequestObjectPayloadInvalid.into_error())?;
            if exp <= now {
                return Err(authorize::error::RequestObjectExpired.into_error());
            }
        }

        if let Some(raw_nbf) = payload.get(JwtClaimNames::NBF) {
            let nbf = numeric_date(raw_nbf)
                .ok_or_else(|| authorize::error::RequestObjectPayloadInvalid.into_error())?;
            if nbf > now {
                return Err(authorize::error::RequestObjectNotYetValid.into_error());
            }
        }

        if let Some(raw_iat) = payload.get(JwtClaimNames::IAT) {
            let iat = numeric_date(raw_iat)
                .ok_or_else(|| authorize::error::RequestObjectPayloadInvalid.into_error())?;
            if iat > now {
                return Err(authorize::error::RequestObjectIatFuture.into_error());
            }
        }

        Ok(())
    }

    fn validate_required_request_object_field(
        payload: &Value,
        field: &str,
        outer: &str,
    ) -> Result<(), AppError> {
        if outer.trim().is_empty() {
            return Ok(());
        }

        if let Some(inner) = payload.get(field).and_then(|value| value.as_str())
            && inner != outer
        {
            return Err(authorize::error::RequestObjectFieldMismatch::new()
                .field(field)
                .into_error());
        }

        Ok(())
    }

    fn validate_optional_request_object_field(
        payload: &Value,
        field: &str,
        outer: Option<&str>,
    ) -> Result<(), AppError> {
        if let (Some(inner), Some(outer)) =
            (payload.get(field).and_then(|value| value.as_str()), outer)
            && inner != outer
        {
            return Err(authorize::error::RequestObjectFieldMismatch::new()
                .field(field)
                .into_error());
        }

        Ok(())
    }

    fn validate_optional_numeric_request_object_field(
        payload: &Value,
        field: &str,
        outer: Option<&str>,
    ) -> Result<(), AppError> {
        if let (Some(inner), Some(outer)) =
            (payload.get(field).and_then(|value| value.as_i64()), outer)
            && inner.to_string() != outer
        {
            return Err(authorize::error::RequestObjectFieldMismatch::new()
                .field(field)
                .into_error());
        }

        Ok(())
    }

    fn validate_optional_json_request_object_field(
        payload: &Value,
        field: &str,
        outer: Option<&str>,
    ) -> Result<(), AppError> {
        if let (Some(inner), Some(outer)) = (payload.get(field), outer) {
            let outer = from_str::<Value>(outer)
                .map_err(authorize::error::RequestObjectJsonInvalid::map_source())?;

            if inner != &outer {
                return Err(authorize::error::RequestObjectFieldMismatch::new()
                    .field(field)
                    .into_error());
            }
        }

        Ok(())
    }

    pub(in super::super) fn parse_claims_request(raw: &str) -> Result<ClaimsRequest, AppError> {
        let value =
            from_str::<Value>(raw).map_err(authorize::error::ClaimsParamInvalid::map_source())?;
        let object = value
            .as_object()
            .ok_or_else(|| authorize::error::ClaimsNotObject.into_error())?;

        // A `null` value (e.g. from a serialized `Option::None`) is treated as
        // absent. Without this, a claims document produced by serializing
        // `ClaimsRequest` — which emits `"id_token": null` when that section is
        // unset — would be rejected on re-parse as "field not an object".
        let map_field = |field: &str| -> Result<Option<ClaimRequestMap>, AppError> {
            match object.get(field) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => value
                    .as_object()
                    .cloned()
                    .map(ClaimRequestMap::from_json_map)
                    .map(Some)
                    .ok_or_else(|| authorize::error::ClaimsFieldNotObject.into_error()),
            }
        };

        Ok(ClaimsRequest {
            id_token: map_field("id_token")?,
            userinfo: map_field("userinfo")?,
        })
    }
}
