//! Private JSONB codecs for `audit.changes` and `audit.auth_methods`.

use std::str::FromStr;

use identity_application::audit::{audit_value_from_json, audit_value_to_json};
use identity_domain::audit::{
    AuditAuthMethod, AuditChange, AuditChangeValue, AuditField, AuditQueryRepositoryError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum AuditChangeValueRowDto {
    Value {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new: Option<Value>,
    },
    Set {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        added: Vec<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        removed: Vec<Value>,
    },
    Redacted,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuditChangeRowDto {
    field: String,
    #[serde(flatten)]
    value: AuditChangeValueRowDto,
}

pub(super) fn encode_changes(changes: &[AuditChange]) -> Result<Option<Value>, serde_json::Error> {
    if changes.is_empty() {
        return Ok(None);
    }
    let dtos: Vec<AuditChangeRowDto> = changes
        .iter()
        .map(|change| AuditChangeRowDto {
            field: change.field.as_ref().to_owned(),
            value: match &change.value {
                AuditChangeValue::Value { old, new } => AuditChangeValueRowDto::Value {
                    old: old.as_ref().map(audit_value_to_json),
                    new: new.as_ref().map(audit_value_to_json),
                },
                AuditChangeValue::Set { added, removed } => AuditChangeValueRowDto::Set {
                    added: added.iter().map(audit_value_to_json).collect(),
                    removed: removed.iter().map(audit_value_to_json).collect(),
                },
                AuditChangeValue::Redacted => AuditChangeValueRowDto::Redacted,
            },
        })
        .collect();
    serde_json::to_value(dtos).map(Some)
}

pub(super) fn decode_changes(
    value: Option<Value>,
) -> Result<Vec<AuditChange>, AuditQueryRepositoryError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let dtos: Vec<AuditChangeRowDto> =
        serde_json::from_value(value).map_err(|_| AuditQueryRepositoryError::CorruptRecord)?;
    dtos.into_iter()
        .map(|dto| {
            let field = AuditField::from_str(&dto.field)
                .map_err(|_| AuditQueryRepositoryError::CorruptRecord)?;
            let value = match dto.value {
                AuditChangeValueRowDto::Value { old, new } => AuditChangeValue::Value {
                    old: old.map(audit_value_from_json),
                    new: new.map(audit_value_from_json),
                },
                AuditChangeValueRowDto::Set { added, removed } => AuditChangeValue::Set {
                    added: added.into_iter().map(audit_value_from_json).collect(),
                    removed: removed.into_iter().map(audit_value_from_json).collect(),
                },
                AuditChangeValueRowDto::Redacted => AuditChangeValue::Redacted,
            };
            Ok(AuditChange { field, value })
        })
        .collect()
}

pub(super) fn encode_auth_methods(methods: &[AuditAuthMethod]) -> Option<Value> {
    (!methods.is_empty()).then(|| {
        Value::from(
            methods
                .iter()
                .map(|method| <&'static str>::from(*method))
                .collect::<Vec<_>>(),
        )
    })
}

pub(super) fn decode_auth_methods(
    value: Option<Value>,
) -> Result<Vec<AuditAuthMethod>, AuditQueryRepositoryError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    serde_json::from_value::<Vec<String>>(value)
        .map_err(|_| AuditQueryRepositoryError::CorruptRecord)?
        .iter()
        .map(|method| {
            AuditAuthMethod::from_str(method).map_err(|_| AuditQueryRepositoryError::CorruptRecord)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        audit::{
            AuditAction, AuditAuthMethod, AuditChange, AuditChangeValue, AuditChanges, AuditField,
            AuditRef, AuditTargetKind, AuditValue,
        },
        authorization::{LocalizedMetadata, LocalizedText},
    };
    use serde_json::json;
    use uuid::Uuid;

    use super::{decode_auth_methods, decode_changes, encode_auth_methods, encode_changes};

    #[test]
    fn legacy_audit_changes_jsonb_round_trips_all_variants() {
        let user_oid = Uuid::parse_str("019c1234-5678-7abc-9def-0123456789ab").unwrap();
        let stored = json!([
            {
                "field": "username",
                "type": "value",
                "old": "alice",
                "new": "bob"
            },
            {
                "field": "names",
                "type": "value",
                "old": [{"locale": "en-US", "value": "Old"}],
                "new": [{"locale": "en-US", "value": "New"}]
            },
            {
                "field": "members",
                "type": "set",
                "added": [{"kind": "user", "oid": "019c1234-5678-7abc-9def-0123456789ab", "label": "Bob"}]
            },
            {
                "field": "required_actions",
                "type": "set",
                "removed": ["change_password"]
            },
            {
                "field": "password",
                "type": "redacted"
            }
        ]);

        let decoded = decode_changes(Some(stored.clone())).unwrap();
        assert_eq!(decoded.len(), 5);
        let reencoded = encode_changes(&decoded).unwrap().unwrap();
        assert_eq!(reencoded, stored);

        let mut changes = AuditChanges::new();
        changes
            .diff(AuditField::Username, "alice", "bob")
            .localized(
                &LocalizedMetadata {
                    names: vec![LocalizedText {
                        locale: "en-US".to_owned(),
                        value: "Old".to_owned(),
                    }],
                    descriptions: vec![],
                },
                &LocalizedMetadata {
                    names: vec![LocalizedText {
                        locale: "en-US".to_owned(),
                        value: "New".to_owned(),
                    }],
                    descriptions: vec![],
                },
            )
            .delta(
                AuditField::Members,
                &[AuditRef::new(
                    AuditTargetKind::User,
                    user_oid,
                    "Bob".to_owned(),
                )],
                &[],
            )
            .delta(AuditField::RequiredActions, &[], &["change_password"])
            .secret(AuditField::Password);

        assert_eq!(encode_changes(changes.as_slice()).unwrap().unwrap(), stored);
        let _ = (
            AuditAction::UserUpdate,
            AuditValue::Null,
            AuditChange {
                field: AuditField::Password,
                value: AuditChangeValue::Redacted,
            },
        );
    }

    #[test]
    fn auth_methods_jsonb_round_trips() {
        let stored = json!(["password", "passkey"]);
        let decoded = decode_auth_methods(Some(stored.clone())).unwrap();
        assert_eq!(
            decoded,
            vec![AuditAuthMethod::Password, AuditAuthMethod::Passkey]
        );
        assert_eq!(encode_auth_methods(&decoded).unwrap(), stored);
    }
}
