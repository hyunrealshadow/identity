use std::collections::HashMap;

use identity_domain::secret::{SealedSecret, SecretPurpose, SecretRef};
use serde_json::{Map, Value, to_value};
use tracing::error;
use uuid::Uuid;

use super::{SettingError, SettingSection};

/// A consistent view of stored setting keys, used by transactional management
/// reads and writes. It holds what is stored: a secret only as its reference.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SettingsSnapshot(HashMap<String, Value>, HashMap<String, Uuid>);

impl SettingsSnapshot {
    #[must_use]
    pub fn from_raw(values: HashMap<String, Value>) -> Self {
        Self(values, HashMap::new())
    }

    /// Records the `oid` of each stored row, which owns the secrets its
    /// value references.
    #[must_use]
    pub fn with_row_oids(mut self, oids: HashMap<String, Uuid>) -> Self {
        self.1 = oids;
        self
    }

    /// The `oid` of each stored row, by key.
    #[must_use]
    pub fn row_oids(&self) -> &HashMap<String, Uuid> {
        &self.1
    }

    /// The `oid` of the row stored for `key`, if there is one.
    #[must_use]
    pub fn row_oid(&self, key: &str) -> Option<Uuid> {
        self.1.get(key).copied()
    }

    /// Returns the raw validated JSON stored for `key`, if present.
    #[must_use]
    pub fn raw_value(&self, key: &str) -> Option<&Value> {
        self.0.get(key)
    }

    /// The section `T`, bound from every setting under `T::PREFIX`.
    #[must_use]
    pub fn section<T: SettingSection>(&self) -> T {
        match decode_section_from_values::<T>(&self.0) {
            Ok(section) => section,
            Err(error) => {
                error!(section = T::PREFIX, error = %error, "failed to bind setting section");
                T::default()
            }
        }
    }

    /// Binds a section into its stored dotted keys, updating every key it owns.
    #[must_use]
    pub fn with_section<T: SettingSection>(mut self, section: &T) -> Self {
        let Ok(tree) = to_value(section) else {
            return self;
        };
        for (key, value) in section_leaves::<T>(&tree) {
            self.0.insert(key, value);
        }
        self
    }

    /// Produces a copy of `self` with `changes` applied to the stored values.
    #[must_use]
    pub fn with_changes(&self, changes: &SettingChanges) -> Self {
        let mut values = self.0.clone();
        for (key, value) in changes.entries() {
            values.insert(key.clone(), value.clone());
        }
        let mut oids = self.1.clone();
        for change in &changes.secrets {
            oids.entry(change.key.clone()).or_insert(change.row_oid);
        }
        Self(values, oids)
    }
}

pub fn decode_section_from_values<T: SettingSection>(
    values: &HashMap<String, Value>,
) -> Result<T, SettingError> {
    let mut entries = values
        .iter()
        .filter_map(|(key, value)| Some((key, section_path(key, T::PREFIX)?, value)))
        .collect::<Vec<_>>();
    // Parents first, so a child key refines the object stored above it.
    entries.sort_unstable_by_key(|(key, ..)| *key);
    let mut tree = Value::Object(Map::new());
    for (_, path, value) in entries {
        merge_at(&mut tree, &path, value.clone());
    }
    let section = T::deserialize(tree).map_err(SettingError::Deserialize)?;
    section
        .validate()
        .map_err(|error| SettingError::Validation(error.to_string()))?;
    Ok(section)
}

#[must_use]
fn section_path<'a>(key: &'a str, prefix: &str) -> Option<Vec<&'a str>> {
    let rest = key.strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    Some(rest.strip_prefix('.')?.split('.').collect())
}

fn merge_at(node: &mut Value, path: &[&str], value: Value) {
    let Some((head, rest)) = path.split_first() else {
        merge(node, value);
        return;
    };
    if !node.is_object() {
        *node = Value::Object(Map::new());
    }
    if let Value::Object(children) = node {
        merge_at(children.entry(*head).or_insert(Value::Null), rest, value);
    }
}

fn merge(node: &mut Value, value: Value) {
    match (node, value) {
        (Value::Object(node), Value::Object(value)) => {
            for (key, child) in value {
                merge(node.entry(key).or_insert(Value::Null), child);
            }
        }
        (node, value) => *node = value,
    }
}

#[must_use]
pub fn section_leaves<T: SettingSection>(value: &Value) -> Vec<(String, Value)> {
    fn visit<T: SettingSection>(path: &str, value: &Value, leaves: &mut Vec<(String, Value)>) {
        if let Value::Object(fields) = value
            && !fields.is_empty()
            && !T::ATOMIC_PATHS.contains(&path)
        {
            for (name, child) in fields {
                let path = if path.is_empty() {
                    name.clone()
                } else {
                    format!("{path}.{name}")
                };
                visit::<T>(&path, child, leaves);
            }
        } else if !path.is_empty() || T::ATOMIC_PATHS.contains(&"") {
            leaves.push((storage_key::<T>(path), value.clone()));
        }
    }

    let mut leaves = Vec::new();
    visit::<T>("", value, &mut leaves);
    leaves
}

fn storage_key<T: SettingSection>(path: &str) -> String {
    if path.is_empty() {
        T::PREFIX.to_owned()
    } else {
        format!("{}.{path}", T::PREFIX)
    }
}

/// A typed batch of setting writes, validated before it reaches storage.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SettingChanges {
    values: Vec<(String, Value)>,
    secrets: Vec<SettingSecretChange>,
}

/// The secrets one setting row starts and stops referencing. They are stored
/// and deleted in the transaction that writes the row, owned by its `oid`.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingSecretChange {
    pub key: String,
    /// The `oid` of the row: the stored one, or the one to create it with.
    pub row_oid: Uuid,
    /// New secrets the row's value now references, sealed for the row.
    pub stored: Vec<SealedSecret>,
    /// Secrets the row's value no longer references, to be deleted.
    pub detached: Vec<(SecretPurpose, SecretRef)>,
}

impl SettingChanges {
    /// Writes every storage key of a section.
    pub fn set_section<T: SettingSection>(mut self, section: &T) -> Result<Self, SettingError> {
        section
            .validate()
            .map_err(|error| SettingError::Validation(error.to_string()))?;
        let value = to_value(section).map_err(SettingError::Serialize)?;
        for (key, value) in section_leaves::<T>(&value) {
            self.values.retain(|(existing, _)| existing != &key);
            self.values.push((key, value));
        }
        Ok(self)
    }

    /// Writes one storage field of a section, leaving its other keys alone.
    pub fn set_section_field<T: SettingSection>(
        mut self,
        section: &T,
        path: &str,
    ) -> Result<Self, SettingError> {
        section
            .validate()
            .map_err(|error| SettingError::Validation(error.to_string()))?;
        let value = to_value(section).map_err(SettingError::Serialize)?;
        let key = storage_key::<T>(path);
        let (_, value) = section_leaves::<T>(&value)
            .into_iter()
            .find(|(candidate, _)| candidate == &key)
            .ok_or_else(|| SettingError::Validation(format!("unknown setting field `{key}`")))?;
        self.values.retain(|(existing, _)| existing != &key);
        self.values.push((key, value));
        Ok(self)
    }

    /// Stores and deletes secrets of the row of `change.key` with this write.
    #[must_use]
    pub fn with_secrets(mut self, change: SettingSecretChange) -> Self {
        if !change.stored.is_empty() || !change.detached.is_empty() {
            self.secrets.push(change);
        }
        self
    }

    /// Removes entries whose value already equals the stored value in
    /// `current`. Secret changes are kept: a new secret always comes with a
    /// new reference, so its row's value changes too.
    #[must_use]
    pub fn filter_unchanged(mut self, current: &HashMap<String, Value>) -> Self {
        self.values
            .retain(|(key, value)| current.get(key) != Some(value));
        self
    }

    #[must_use]
    pub fn entries(&self) -> &[(String, Value)] {
        &self.values
    }

    #[must_use]
    pub fn secrets(&self) -> &[SettingSecretChange] {
        &self.secrets
    }

    /// The `oid` to create the row of `key` with, when this change brings
    /// secrets for a row not stored yet.
    #[must_use]
    pub fn row_oid(&self, key: &str) -> Option<Uuid> {
        self.secrets
            .iter()
            .find(|change| change.key == key)
            .map(|change| change.row_oid)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.secrets.is_empty()
    }

    /// The values and the secret changes, apart.
    #[must_use]
    pub fn into_parts(self) -> (Vec<(String, Value)>, Vec<SettingSecretChange>) {
        (self.values, self.secrets)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    use super::{SettingChanges, SettingsSnapshot};
    use crate::{
        authentication::settings::PasswordSettings,
        openid_connect::settings::DeviceAuthorizationSettings,
        setting::{SettingSection, SettingValidationError},
    };

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct DynamicRegistration {
        enabled: bool,
    }

    /// The fields stored depend on the variant.
    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "method", rename_all = "snake_case")]
    enum Authentication {
        #[default]
        None,
        Password {
            username: String,
        },
    }

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct OpenIdConnect {
        dynamic_registration: DynamicRegistration,
        device_authorization: DeviceAuthorizationSettings,
        authentication: Authentication,
    }

    impl SettingSection for OpenIdConnect {
        const PREFIX: &'static str = "test";
        const ATOMIC_PATHS: &'static [&'static str] = &["authentication"];

        fn validate(&self) -> Result<(), SettingValidationError> {
            if self.device_authorization.request_ttl_seconds < 1
                || self.device_authorization.polling_interval_seconds < 1
            {
                return Err(SettingValidationError::new("invalid device interval"));
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
    #[serde(transparent)]
    struct DynamicMap(BTreeMap<String, String>);

    impl SettingSection for DynamicMap {
        const PREFIX: &'static str = "test.map";
        const ATOMIC_PATHS: &'static [&'static str] = &[""];
    }

    fn raw(entries: &[(&str, Value)]) -> HashMap<String, Value> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    #[test]
    fn nested_structs_are_split_and_variant_values_stay_whole() {
        let section = OpenIdConnect {
            dynamic_registration: DynamicRegistration { enabled: true },
            device_authorization: DeviceAuthorizationSettings {
                request_ttl_seconds: 30,
                polling_interval_seconds: 2,
            },
            authentication: Authentication::Password {
                username: "mailer".to_owned(),
            },
        };

        let snapshot = SettingsSnapshot::default().with_section(&section);

        assert_eq!(snapshot.section::<OpenIdConnect>(), section);
        assert_eq!(
            snapshot.raw_value("test.dynamic_registration.enabled"),
            Some(&json!(true))
        );
        assert_eq!(
            snapshot.raw_value("test.device_authorization.request_ttl_seconds"),
            Some(&json!(30))
        );
        assert_eq!(
            snapshot.raw_value("test.device_authorization.polling_interval_seconds"),
            Some(&json!(2))
        );
        assert_eq!(snapshot.raw_value("test.device_authorization"), None);
        assert_eq!(
            snapshot.raw_value("test.authentication"),
            Some(&json!({ "method": "password", "username": "mailer" }))
        );

        // Switching the variant replaces the stored value, leaving no field behind.
        let cleared = OpenIdConnect {
            authentication: Authentication::None,
            ..section
        };
        let snapshot = snapshot.with_section(&cleared);
        assert_eq!(snapshot.section::<OpenIdConnect>(), cleared);
        assert_eq!(
            snapshot.raw_value("test.authentication"),
            Some(&json!({ "method": "none" }))
        );
    }

    #[test]
    fn empty_atomic_path_stores_the_whole_section_at_its_prefix() {
        let map = DynamicMap(BTreeMap::from([("welcome".to_owned(), "hi".to_owned())]));
        let snapshot = SettingsSnapshot::default().with_section(&map);
        assert_eq!(snapshot.section::<DynamicMap>(), map);

        let changes = SettingChanges::default().set_section(&map).unwrap();
        assert_eq!(
            changes.entries().to_vec(),
            vec![("test.map".to_owned(), json!({ "welcome": "hi" }))]
        );
    }

    #[test]
    fn changes_validate_and_keep_the_last_value_per_key() {
        let mut invalid = OpenIdConnect::default();
        invalid.device_authorization.request_ttl_seconds = 0;
        assert!(SettingChanges::default().set_section(&invalid).is_err());

        let changes = SettingChanges::default()
            .set_section_field(&PasswordSettings::default(), "min_length")
            .unwrap()
            .set_section_field(
                &PasswordSettings {
                    min_length: 16,
                    ..PasswordSettings::default()
                },
                "min_length",
            )
            .unwrap();
        assert_eq!(
            changes.entries().to_vec(),
            vec![("auth.password.min_length".to_owned(), json!(16))]
        );
    }

    #[test]
    fn filter_unchanged_drops_entries_matching_current_storage() {
        let current = raw(&[
            ("test.dynamic_registration.enabled", json!(true)),
            ("test.device_authorization.request_ttl_seconds", json!(600)),
            (
                "test.device_authorization.polling_interval_seconds",
                json!(5),
            ),
            ("test.authentication", json!({ "method": "none" })),
        ]);
        let next = OpenIdConnect {
            dynamic_registration: DynamicRegistration { enabled: true },
            device_authorization: DeviceAuthorizationSettings {
                request_ttl_seconds: 300,
                polling_interval_seconds: 5,
            },
            authentication: Authentication::None,
        };
        let changes = SettingChanges::default()
            .set_section(&next)
            .unwrap()
            .filter_unchanged(&current);

        assert_eq!(
            changes.entries().to_vec(),
            vec![(
                "test.device_authorization.request_ttl_seconds".to_owned(),
                json!(300)
            )]
        );
    }
}
