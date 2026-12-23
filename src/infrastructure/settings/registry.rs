use std::{
    any::{Any, TypeId},
    collections::{HashMap, HashSet},
    sync::Arc,
};

use arc_swap::ArcSwap;
use identity_application::setting::{
    Setting, SettingError, SettingRegistrar, SettingSection, SettingsSnapshot,
    binding::{decode_section_from_values, section_leaves},
    declare_application_settings,
};
use serde_json::{Value, to_value};

pub(crate) trait LiveSettingSlot: Send + Sync {
    fn as_any(&self) -> &dyn Any;

    fn reload(&self, raw: &HashMap<String, Value>) -> Result<bool, SettingError>;
}

struct TypedSettingSlot<T> {
    slot: Arc<ArcSwap<T>>,
}

impl<T: SettingSection> LiveSettingSlot for TypedSettingSlot<T> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn reload(&self, raw: &HashMap<String, Value>) -> Result<bool, SettingError> {
        let next = decode_section_from_values::<T>(raw)?;
        let previous = self.slot.load();
        if **previous == next {
            return Ok(false);
        }
        self.slot.store(Arc::new(next));
        Ok(true)
    }
}

type ValidateSection =
    Arc<dyn Fn(&HashMap<String, Value>) -> Result<(), SettingError> + Send + Sync>;
type CreateSlot = Arc<
    dyn Fn(&HashMap<String, Value>) -> Result<Box<dyn LiveSettingSlot>, SettingError> + Send + Sync,
>;

#[derive(Clone)]
pub(crate) struct SectionBinding {
    pub prefix: &'static str,
    pub type_id: TypeId,
    pub defaults: Vec<(String, Value)>,
    pub keys: HashSet<String>,
    decode_validate: ValidateSection,
    create_slot: CreateSlot,
}

impl SectionBinding {
    fn of<T: SettingSection>() -> Self {
        let defaults_json = to_value(T::default()).expect("setting section default must serialize");
        let defaults = section_leaves::<T>(&defaults_json);
        let keys = defaults.iter().map(|(key, _)| key.clone()).collect();
        Self {
            prefix: T::PREFIX,
            type_id: TypeId::of::<T>(),
            defaults,
            keys,
            decode_validate: Arc::new(|raw| {
                decode_section_from_values::<T>(raw)?;
                Ok(())
            }),
            create_slot: Arc::new(|raw| {
                let initial = decode_section_from_values::<T>(raw)?;
                Ok(Box::new(TypedSettingSlot {
                    slot: Arc::new(ArcSwap::from_pointee(initial)),
                }))
            }),
        }
    }

    pub(crate) fn effective_raw(&self, source: &HashMap<String, Value>) -> HashMap<String, Value> {
        self.defaults
            .iter()
            .map(|(key, default_json)| {
                let value = source.get(key).unwrap_or(default_json).clone();
                (key.clone(), value)
            })
            .collect()
    }
}

/// The live slot of every registered section.
pub(crate) type SettingSlots = HashMap<TypeId, Box<dyn LiveSettingSlot>>;

/// The registered setting sections in the `setting` table and how to bind them.
#[derive(Clone, Default)]
pub struct SettingRegistry {
    sections: Vec<SectionBinding>,
    registered_keys: HashSet<String>,
}

impl SettingRegistrar for SettingRegistry {
    fn register<T: SettingSection>(&mut self) {
        let type_id = TypeId::of::<T>();
        assert!(
            self.sections.iter().all(|entry| entry.type_id != type_id),
            "setting section `{}` is registered twice",
            T::PREFIX
        );
        let binding = SectionBinding::of::<T>();
        for (key, _) in &binding.defaults {
            assert!(
                self.registered_keys.insert(key.clone()),
                "setting `{key}` is registered twice"
            );
        }
        self.sections.push(binding);
    }
}

impl SettingRegistry {
    #[must_use]
    pub fn register<T: SettingSection>(mut self) -> Self {
        SettingRegistrar::register::<T>(&mut self);
        self
    }

    /// Serialized default of every registered setting key, for seeding the store.
    pub fn defaults(&self) -> Result<Vec<(String, Value)>, SettingError> {
        Ok(self
            .sections
            .iter()
            .flat_map(|section| section.defaults.iter().cloned())
            .collect())
    }

    /// Validates all registered sections from `raw` and returns a snapshot
    /// containing effective values (falling back to declared defaults).
    pub fn resolve_snapshot(
        &self,
        raw: &HashMap<String, Value>,
    ) -> Result<SettingsSnapshot, SettingError> {
        let mut effective = HashMap::with_capacity(self.registered_keys.len());
        for section in &self.sections {
            let section_raw = section.effective_raw(raw);
            (section.decode_validate)(&section_raw)?;
            effective.extend(section_raw);
        }
        Ok(SettingsSnapshot::from_raw(effective))
    }

    pub(crate) fn sections(&self) -> &[SectionBinding] {
        &self.sections
    }

    pub(crate) fn create_slots(
        &self,
        raw: &HashMap<String, Value>,
    ) -> Result<(HashMap<String, Value>, SettingSlots), SettingError> {
        let mut effective = HashMap::with_capacity(self.registered_keys.len());
        let mut slots = HashMap::with_capacity(self.sections.len());
        for section in &self.sections {
            let section_raw = section.effective_raw(raw);
            let slot = (section.create_slot)(&section_raw)?;
            slots.insert(section.type_id, slot);
            effective.extend(section_raw);
        }
        Ok((effective, slots))
    }

    pub(crate) fn downcast_setting<T: SettingSection>(slot: &dyn LiveSettingSlot) -> Setting<T> {
        let typed = slot
            .as_any()
            .downcast_ref::<TypedSettingSlot<T>>()
            .expect("slot type must match TypeId");
        Setting::from_shared(Arc::clone(&typed.slot))
    }
}

/// Builds the setting registry from the application's declarative manifest.
#[must_use]
pub fn application_setting_registry() -> SettingRegistry {
    let mut registry = SettingRegistry::default();
    declare_application_settings(&mut registry);
    registry
}

#[cfg(test)]
mod tests {
    use std::{any::TypeId, collections::HashMap};

    use identity_application::{
        authentication::settings::PasswordSettings,
        install::settings::InstallationSettings,
        setting::{AppSettings, SettingSection, SettingValidationError},
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};

    use super::{SettingRegistry, application_setting_registry};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    struct RangeSection {
        min: i64,
        max: i64,
    }

    impl Default for RangeSection {
        fn default() -> Self {
            Self { min: 0, max: 100 }
        }
    }

    impl SettingSection for RangeSection {
        const PREFIX: &'static str = "range";

        fn validate(&self) -> Result<(), SettingValidationError> {
            if self.min > self.max {
                return Err(SettingValidationError::new("min must not exceed max"));
            }
            Ok(())
        }
    }

    fn raw(entries: &[(&str, Value)]) -> HashMap<String, Value> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    #[test]
    fn application_registry_builds_unique_defaults() {
        let defaults: HashMap<String, Value> = application_setting_registry()
            .defaults()
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(defaults.len(), 51);
        for key in [
            "app.domain",
            "app.login_domain",
            "app.console_domain",
            "app.login_client_id",
            "app.console_client_id",
            "app.installation.initialized",
            "app.installation.initialized_at",
            "auth.password.hash_options",
            "auth.password.breached_check_enabled",
            "auth.password.max_age_days",
            "auth.password.history_count",
            "auth.password.min_length",
            "auth.login.identifier_enumeration_allowed",
            "auth.login.email_sign_in_enabled",
            "auth.login.password_reset_enabled",
            "auth.login.registration_enabled",
            "auth.login.max_failed_attempts",
            "auth.login.lockout_duration_minutes",
            "auth.session.lifetime_hours",
            "auth.session.elevated_authentication_lifetime_minutes",
            "auth.session.recent_authentication_lifetime_minutes",
            "auth.session.login_lifetime_minutes",
            "openid_connect.oauth_version",
            "openid_connect.default_access_token_format",
            "openid_connect.dynamic_registration.enabled",
            "openid_connect.pushed_authorization.request_ttl_seconds",
            "openid_connect.pushed_authorization.require_pushed_authorization_requests",
            "openid_connect.device_authorization.request_ttl_seconds",
            "openid_connect.device_authorization.polling_interval_seconds",
            "openid_connect.tokens.access_token_lifetime_seconds",
            "openid_connect.tokens.id_token_lifetime_seconds",
            "openid_connect.tokens.refresh_token_lifetime_days",
            "openid_connect.tokens.authorization_code_lifetime_seconds",
            "email.delivery.enabled",
            "email.delivery.host",
            "email.delivery.port",
            "email.delivery.security",
            "email.delivery.sender_address",
            "email.delivery.sender_name",
            "email.delivery.authentication",
            "email.policy.sign_in_code_lifetime_minutes",
            "email.policy.password_reset_lifetime_minutes",
            "email.policy.registration_lifetime_minutes",
            "email.policy.email_verification_lifetime_hours",
            "email.policy.user_invitation_lifetime_days",
            "email.policy.resend_interval_seconds",
            "email.policy.login_max_sends",
            "email.policy.verification_max_sends",
            "email.policy.verification_send_window_hours",
            "email.templates",
        ] {
            assert!(defaults.contains_key(key), "missing default key `{key}`");
        }
    }

    #[test]
    #[should_panic(expected = "registered twice")]
    fn rejects_duplicate_registration() {
        let _ = SettingRegistry::default()
            .register::<RangeSection>()
            .register::<RangeSection>();
    }

    #[test]
    fn nested_prefix_sections_are_isolated_when_reloading_slots() {
        let registry = application_setting_registry();
        let (effective, slots) = registry
            .create_slots(&raw(&[
                ("app.domain", json!("identity.example.com")),
                ("app.console_domain", json!("https://console.example.com")),
                ("app.installation.initialized", json!(false)),
            ]))
            .unwrap();
        let snapshot = registry.resolve_snapshot(&effective).unwrap();
        assert!(!snapshot.section::<InstallationSettings>().initialized);
        assert_eq!(
            snapshot.section::<AppSettings>().console_domain.as_deref(),
            Some("https://console.example.com")
        );

        let app_slot = &slots[&TypeId::of::<AppSettings>()];
        let install_slot = &slots[&TypeId::of::<InstallationSettings>()];

        // An invalid `app.console_domain` fails `AppSettings` reload while
        // `InstallationSettings` reloads cleanly on its own keys.
        assert!(
            app_slot
                .reload(&raw(&[("app.console_domain", json!("http://bad.example"))]))
                .is_err()
        );
        assert!(
            install_slot
                .reload(&raw(&[("app.installation.initialized", json!(true))]))
                .unwrap()
        );
        assert!(
            SettingRegistry::downcast_setting::<InstallationSettings>(install_slot.as_ref())
                .current()
                .initialized
        );
        assert_eq!(
            SettingRegistry::downcast_setting::<AppSettings>(app_slot.as_ref())
                .current()
                .console_domain
                .as_deref(),
            Some("https://console.example.com")
        );
    }

    #[test]
    fn object_fields_reject_incomplete_objects_on_reload() {
        let registry = application_setting_registry();
        let (_, slots) = registry.create_slots(&HashMap::new()).unwrap();
        let password_slot = &slots[&TypeId::of::<PasswordSettings>()];

        let incomplete = raw(&[(
            "auth.password.hash_options",
            json!({ "algorithm": "argon2", "time_cost": 4 }),
        )]);
        assert!(password_slot.reload(&incomplete).is_err());
        assert_eq!(
            *SettingRegistry::downcast_setting::<PasswordSettings>(password_slot.as_ref())
                .current(),
            PasswordSettings::default()
        );
    }
}
