//! Serde JSON adapters for [`AuditValue`] at the application/infrastructure boundary.

use identity_domain::audit::AuditValue;
use serde::Serialize;
use serde_json::{Map, Number, Value};

/// Converts a [`serde_json::Value`] into a domain [`AuditValue`].
#[must_use]
pub fn audit_value_from_json(value: Value) -> AuditValue {
    match value {
        Value::Null => AuditValue::Null,
        Value::Bool(b) => AuditValue::Bool(b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                AuditValue::Int(i)
            } else if let Some(u) = n.as_u64() {
                AuditValue::Uint(u)
            } else if let Some(f) = n.as_f64() {
                AuditValue::Float(f)
            } else {
                AuditValue::Null
            }
        }
        Value::String(s) => AuditValue::Text(s),
        Value::Array(items) => {
            AuditValue::Array(items.into_iter().map(audit_value_from_json).collect())
        }
        Value::Object(map) => AuditValue::Object(
            map.into_iter()
                .map(|(k, v)| (k, audit_value_from_json(v)))
                .collect(),
        ),
    }
}

/// Converts a domain [`AuditValue`] back into a [`serde_json::Value`].
#[must_use]
pub fn audit_value_to_json(value: &AuditValue) -> Value {
    match value {
        AuditValue::Null => Value::Null,
        AuditValue::Bool(b) => Value::Bool(*b),
        AuditValue::Int(i) => Value::Number((*i).into()),
        AuditValue::Uint(u) => Value::Number((*u).into()),
        AuditValue::Float(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        AuditValue::Text(s) => Value::String(s.clone()),
        AuditValue::Array(items) => Value::Array(items.iter().map(audit_value_to_json).collect()),
        AuditValue::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), audit_value_to_json(v));
            }
            Value::Object(out)
        }
    }
}

/// Converts any [`Serialize`] value into a domain [`AuditValue`].
#[must_use]
pub fn audit_value_from_serialize<T: Serialize + ?Sized>(value: &T) -> AuditValue {
    serde_json::to_value(value).map_or(AuditValue::Null, audit_value_from_json)
}
