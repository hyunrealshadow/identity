//! Wire-format JSON conversion for OIDC Core §5.5 `claims` request parameters.

use std::{collections::BTreeMap, str::FromStr};

use identity_domain::oauth_grant::{ClaimRequestMap, ClaimRequestSpec, ClaimValue, ClaimsRequest};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::error::{AppError, codes::authorize::error as authorize_error};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClaimsRequestWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo: Option<BTreeMap<String, Value>>,
}

impl From<&ClaimsRequest> for ClaimsRequestWire {
    fn from(value: &ClaimsRequest) -> Self {
        Self {
            id_token: value.id_token.as_ref().map(claim_map_to_wire),
            userinfo: value.userinfo.as_ref().map(claim_map_to_wire),
        }
    }
}

impl From<ClaimsRequestWire> for ClaimsRequest {
    fn from(value: ClaimsRequestWire) -> Self {
        Self {
            id_token: value.id_token.map(claim_map_from_wire),
            userinfo: value.userinfo.map(claim_map_from_wire),
        }
    }
}

#[must_use]
pub fn claim_value_from_json(value: Value) -> ClaimValue {
    match value {
        Value::Null => ClaimValue::Null,
        Value::Bool(b) => ClaimValue::Bool(b),
        Value::Number(n) => ClaimValue::Number(n.to_string()),
        Value::String(s) => ClaimValue::String(s),
        Value::Array(items) => {
            ClaimValue::Array(items.into_iter().map(claim_value_from_json).collect())
        }
        Value::Object(entries) => ClaimValue::Object(
            entries
                .into_iter()
                .map(|(k, v)| (k, claim_value_from_json(v)))
                .collect(),
        ),
    }
}

#[must_use]
pub fn claim_value_to_json(value: &ClaimValue) -> Value {
    match value {
        ClaimValue::Null => Value::Null,
        ClaimValue::Bool(b) => Value::Bool(*b),
        ClaimValue::Number(n) => Number::from_str(n)
            .map(Value::Number)
            .unwrap_or_else(|_| Value::String(n.clone())),
        ClaimValue::String(s) => Value::String(s.clone()),
        ClaimValue::Array(items) => Value::Array(items.iter().map(claim_value_to_json).collect()),
        ClaimValue::Object(entries) => Value::Object(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), claim_value_to_json(v)))
                .collect(),
        ),
    }
}

#[must_use]
pub fn claim_spec_from_json(value: Value) -> ClaimRequestSpec {
    let Value::Object(mut obj) = value else {
        return ClaimRequestSpec::bare();
    };
    let essential = obj
        .remove("essential")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let claim_value = obj.remove("value").map(claim_value_from_json);
    let values = obj.remove("values").and_then(|v| match v {
        Value::Array(items) => Some(items.into_iter().map(claim_value_from_json).collect()),
        _ => None,
    });
    let extra = obj
        .into_iter()
        .map(|(k, v)| (k, claim_value_from_json(v)))
        .collect();
    ClaimRequestSpec {
        essential,
        value: claim_value,
        values,
        extra,
    }
}

#[must_use]
pub fn claim_spec_to_json(spec: &ClaimRequestSpec) -> Value {
    if spec.is_bare() {
        return Value::Null;
    }
    let mut map = Map::new();
    if spec.essential {
        map.insert("essential".to_owned(), Value::Bool(true));
    }
    if let Some(value) = &spec.value {
        map.insert("value".to_owned(), claim_value_to_json(value));
    }
    if let Some(values) = &spec.values {
        map.insert(
            "values".to_owned(),
            Value::Array(values.iter().map(claim_value_to_json).collect()),
        );
    }
    for (k, v) in &spec.extra {
        map.insert(k.clone(), claim_value_to_json(v));
    }
    Value::Object(map)
}

#[must_use]
pub fn claim_map_from_json_map(map: Map<String, Value>) -> ClaimRequestMap {
    ClaimRequestMap::new(
        map.into_iter()
            .map(|(k, v)| (k, claim_spec_from_json(v)))
            .collect(),
    )
}

fn claim_map_from_wire(map: BTreeMap<String, Value>) -> ClaimRequestMap {
    ClaimRequestMap::new(
        map.into_iter()
            .map(|(k, v)| (k, claim_spec_from_json(v)))
            .collect(),
    )
}

fn claim_map_to_wire(map: &ClaimRequestMap) -> BTreeMap<String, Value> {
    map.claims()
        .iter()
        .map(|(k, v)| (k.clone(), claim_spec_to_json(v)))
        .collect()
}

pub fn serialize_claims_request(claims: &ClaimsRequest) -> Result<String, serde_json::Error> {
    serde_json::to_string(&ClaimsRequestWire::from(claims))
}

#[must_use]
pub fn claims_request_to_json_value(claims: &ClaimsRequest) -> Value {
    serde_json::to_value(ClaimsRequestWire::from(claims)).unwrap_or(Value::Null)
}

pub fn claims_request_from_json_value(value: Value) -> Result<ClaimsRequest, serde_json::Error> {
    serde_json::from_value::<ClaimsRequestWire>(value).map(ClaimsRequest::from)
}

pub fn parse_claims_request(raw: &str) -> Result<ClaimsRequest, AppError> {
    let value = serde_json::from_str::<Value>(raw)
        .map_err(authorize_error::ClaimsParamInvalid::map_source())?;
    let object = value
        .as_object()
        .ok_or_else(|| authorize_error::ClaimsNotObject.into_error())?;

    let map_field = |field: &str| -> Result<Option<ClaimRequestMap>, AppError> {
        match object.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => value
                .as_object()
                .cloned()
                .map(claim_map_from_json_map)
                .map(Some)
                .ok_or_else(|| authorize_error::ClaimsFieldNotObject.into_error()),
        }
    };

    Ok(ClaimsRequest {
        id_token: map_field("id_token")?,
        userinfo: map_field("userinfo")?,
    })
}
