use std::collections::BTreeMap;

use domain::secret::KekId;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{ConfigResult, SecretSourceConfig, invalid_config};
use crate::secret::StaticKeyEncryptionKeyRing;

/// The key encryption keys that seal secrets at rest. They live outside the
/// database; a change takes effect on restart.
///
/// ```yaml
/// key_encryption:
///   active_key: 2026-12
///   keys:
///     2026-12:
///       file: /run/secrets/identity-kek-2026-12
///     2026-06:
///       environment: IDENTITY_KEK_2026_06
///   retired_keys: [2026-06]
/// ```
///
/// Each key is standard base64 of 32 random bytes. New secrets are sealed
/// with `active_key`; the others only open what they sealed. A background
/// job rewraps the secrets of `retired_keys` with the active key; a retired
/// key can be removed once it wraps nothing. A key id must never be reused
/// for different key material.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEncryptionConfig {
    #[serde(default)]
    pub active_key: String,
    #[serde(default)]
    pub keys: BTreeMap<String, SecretSourceConfig>,
    #[serde(default)]
    pub retired_keys: Vec<String>,
}

impl KeyEncryptionConfig {
    /// Checks the shape without reading any key material.
    pub fn validate(&self) -> ConfigResult<()> {
        if self.keys.is_empty() {
            return Err(invalid_config(
                "key_encryption.keys must configure at least one key encryption key",
            )
            .into());
        }
        for (id, source) in &self.keys {
            let kid = kek_id(id, "key_encryption.keys")?;
            source.validate(&format!("key_encryption.keys.{kid}"))?;
        }
        let active = kek_id(&self.active_key, "key_encryption.active_key")?;
        if !self.keys.contains_key(active.as_str()) {
            return Err(invalid_config(format!(
                "key_encryption.active_key {active} is not one of key_encryption.keys"
            ))
            .into());
        }
        for id in &self.retired_keys {
            let kid = kek_id(id, "key_encryption.retired_keys")?;
            if kid == active {
                return Err(invalid_config(format!(
                    "key_encryption.retired_keys cannot retire the active key {kid}"
                ))
                .into());
            }
            if !self.keys.contains_key(kid.as_str()) {
                return Err(invalid_config(format!(
                    "key_encryption.retired_keys {kid} is not one of key_encryption.keys"
                ))
                .into());
            }
        }
        Ok(())
    }

    /// Reads every configured key and builds the ring. Fails if any key cannot
    /// be read or is not 32 bytes of standard base64.
    pub fn key_ring(&self) -> ConfigResult<StaticKeyEncryptionKeyRing> {
        self.validate()?;
        let mut encoded = Vec::with_capacity(self.keys.len());
        for (id, source) in &self.keys {
            let kid = kek_id(id, "key_encryption.keys")?;
            let material = source.resolve()?.ok_or_else(|| {
                invalid_config(format!("key_encryption.keys.{kid} is not available"))
            })?;
            encoded.push((kid, Zeroizing::new(material)));
        }
        let active = kek_id(&self.active_key, "key_encryption.active_key")?;
        let retired = self
            .retired_keys
            .iter()
            .map(|id| kek_id(id, "key_encryption.retired_keys"))
            .collect::<ConfigResult<Vec<_>>>()?;
        StaticKeyEncryptionKeyRing::new(active, encoded)
            .and_then(|ring| ring.with_retired(retired))
            .map_err(|error| invalid_config(format!("key_encryption: {error}")).into())
    }
}

fn kek_id(value: &str, field: &str) -> ConfigResult<KekId> {
    KekId::new(value.trim()).map_err(|error| invalid_config(format!("{field}: {error}")).into())
}

#[cfg(test)]
mod tests {
    use std::{env, fs};

    use base64::{Engine, engine::general_purpose::STANDARD};
    use noyalib::compat::serde_yaml::from_str;
    use uuid::Uuid;

    use super::KeyEncryptionConfig;

    fn config(yaml: &str) -> KeyEncryptionConfig {
        from_str(yaml).unwrap()
    }

    #[test]
    fn validation_requires_a_configured_active_key() {
        assert!(config("{}").validate().is_err());
        assert!(
            config("active_key: b\nkeys:\n  a:\n    token: x\n")
                .validate()
                .is_err()
        );
        assert!(
            config("active_key: a\nkeys:\n  a:\n    token: x\n    file: y\n")
                .validate()
                .is_err()
        );
        assert!(
            config("active_key: 'a b'\nkeys:\n  'a b':\n    token: x\n")
                .validate()
                .is_err()
        );
        assert!(
            config("active_key: a\nkeys:\n  a:\n    token: x\n")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn only_a_configured_key_other_than_the_active_one_can_be_retired() {
        let keys = "keys:\n  a:\n    token: x\n  b:\n    token: y\n";
        assert!(
            config(&format!("active_key: b\nretired_keys: [a]\n{keys}"))
                .validate()
                .is_ok()
        );
        assert!(
            config(&format!("active_key: b\nretired_keys: [b]\n{keys}"))
                .validate()
                .is_err()
        );
        assert!(
            config(&format!("active_key: b\nretired_keys: [c]\n{keys}"))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn key_ring_reads_keys_from_files_and_rejects_bad_material() {
        let file = env::temp_dir().join(format!("identity-kek-{}", Uuid::new_v4()));
        fs::write(&file, format!("{}\n", STANDARD.encode([7_u8; 32]))).unwrap();
        let path = file.display().to_string();
        let ring = config(&format!("active_key: a\nkeys:\n  a:\n    file: {path}\n")).key_ring();
        fs::remove_file(&file).unwrap();
        let ring = ring.unwrap();
        assert_eq!(
            application::secret::KeyEncryptionKeyRing::active(&ring).as_str(),
            "a"
        );

        let short = STANDARD.encode([7_u8; 16]);
        let error = config(&format!("active_key: a\nkeys:\n  a:\n    token: {short}\n"))
            .key_ring()
            .unwrap_err()
            .to_string();
        assert!(error.contains("key_encryption"));
        assert!(!error.contains(&short));

        assert!(
            config(
                "active_key: a\nkeys:\n  a:\n    environment: IDENTITY_TEST_UNSET_KEK_VARIABLE\n"
            )
            .key_ring()
            .is_err()
        );
    }
}
