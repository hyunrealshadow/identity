//! The instance-wide protocol defaults and how they are edited.

mod management;

use identity_domain::{
    client::{AccessTokenFormat, OAuthProtocolVersion},
    key::JwaSigningAlgorithm,
};
use serde::{Deserialize, Serialize};

pub use management::{ProtocolSettingsGroup, ProtocolSettingsService};

use crate::setting::{SettingRange, SettingSection, SettingValidationError};

pub const PUSHED_AUTHORIZATION_LIFETIME_RANGE: SettingRange = SettingRange::new(10, 600);
pub const DEVICE_AUTHORIZATION_LIFETIME_RANGE: SettingRange = SettingRange::new(60, 3_600);
pub const DEVICE_POLLING_INTERVAL_RANGE: SettingRange = SettingRange::new(1, 60);
pub const ACCESS_TOKEN_LIFETIME_RANGE: SettingRange = SettingRange::new(60, 86_400);
pub const ID_TOKEN_LIFETIME_RANGE: SettingRange = SettingRange::new(60, 86_400);
pub const REFRESH_TOKEN_LIFETIME_DAYS_RANGE: SettingRange = SettingRange::new(1, 365);
pub const AUTHORIZATION_CODE_LIFETIME_RANGE: SettingRange = SettingRange::new(30, 600);

/// Tunables of the RFC 8628 device authorization flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceAuthorizationSettings {
    pub request_ttl_seconds: i64,
    pub polling_interval_seconds: i64,
}

impl Default for DeviceAuthorizationSettings {
    fn default() -> Self {
        Self {
            request_ttl_seconds: 600,
            polling_interval_seconds: 5,
        }
    }
}

/// RFC 7591 dynamic client registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DynamicRegistrationSettings {
    pub enabled: bool,
}

/// Default lifetimes for tokens and authorization codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TokenLifetimeSettings {
    pub access_token_lifetime_seconds: i64,
    pub id_token_lifetime_seconds: i64,
    pub refresh_token_lifetime_days: i64,
    pub authorization_code_lifetime_seconds: i64,
}

impl Default for TokenLifetimeSettings {
    fn default() -> Self {
        Self {
            access_token_lifetime_seconds: 3_600,
            id_token_lifetime_seconds: 3_600,
            refresh_token_lifetime_days: 30,
            authorization_code_lifetime_seconds: 600,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PushedAuthorizationSettings {
    pub request_ttl_seconds: i64,
    pub require_pushed_authorization_requests: bool,
}
impl Default for PushedAuthorizationSettings {
    fn default() -> Self {
        Self {
            request_ttl_seconds: 90,
            require_pushed_authorization_requests: false,
        }
    }
}

mod oauth_version_wire {
    use identity_domain::client::OAuthProtocolVersion;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(
        value: &OAuthProtocolVersion,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OAuthProtocolVersion, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(D::Error::custom)
    }
}

mod access_token_format_wire {
    use identity_domain::client::AccessTokenFormat;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(
        value: &AccessTokenFormat,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<AccessTokenFormat, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(D::Error::custom)
    }
}

mod default_signing_algorithm_wire {
    use identity_domain::key::JwaSigningAlgorithm;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(
        value: &Option<JwaSigningAlgorithm>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(alg) => serializer.serialize_some(alg.as_str()),
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<JwaSigningAlgorithm>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        raw.map(|value| value.parse().map_err(D::Error::custom))
            .transpose()
    }
}

/// Every `openid_connect.*` setting, bound as one section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct OpenIdConnectSettings {
    pub pushed_authorization: PushedAuthorizationSettings,
    /// Default protocol rules for clients without an explicit override.
    #[serde(with = "oauth_version_wire")]
    pub oauth_version: OAuthProtocolVersion,
    /// Access token format for clients without an explicit override.
    #[serde(with = "access_token_format_wire")]
    pub default_access_token_format: AccessTokenFormat,
    pub dynamic_registration: DynamicRegistrationSettings,
    pub device_authorization: DeviceAuthorizationSettings,
    pub tokens: TokenLifetimeSettings,
    /// Instance-wide default signing algorithm for clients without an an explicit override.
    #[serde(with = "default_signing_algorithm_wire")]
    pub default_signing_algorithm: Option<JwaSigningAlgorithm>,
}

impl SettingSection for OpenIdConnectSettings {
    const PREFIX: &'static str = "openid_connect";

    fn validate(&self) -> Result<(), SettingValidationError> {
        PUSHED_AUTHORIZATION_LIFETIME_RANGE.check(
            self.pushed_authorization.request_ttl_seconds,
            "pushed_authorization_request_lifetime_seconds",
        )?;
        DEVICE_AUTHORIZATION_LIFETIME_RANGE.check(
            self.device_authorization.request_ttl_seconds,
            "device_authorization_request_lifetime_seconds",
        )?;
        DEVICE_POLLING_INTERVAL_RANGE.check(
            self.device_authorization.polling_interval_seconds,
            "device_authorization_polling_interval_seconds",
        )?;
        ACCESS_TOKEN_LIFETIME_RANGE.check(
            self.tokens.access_token_lifetime_seconds,
            "access_token_lifetime_seconds",
        )?;
        ID_TOKEN_LIFETIME_RANGE.check(
            self.tokens.id_token_lifetime_seconds,
            "id_token_lifetime_seconds",
        )?;
        REFRESH_TOKEN_LIFETIME_DAYS_RANGE.check(
            self.tokens.refresh_token_lifetime_days,
            "refresh_token_lifetime_days",
        )?;
        AUTHORIZATION_CODE_LIFETIME_RANGE.check(
            self.tokens.authorization_code_lifetime_seconds,
            "authorization_code_lifetime_seconds",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::{
        client::{AccessTokenFormat, OAuthProtocolVersion},
        key::JwaSigningAlgorithm,
    };
    use serde_json::json;

    use super::{
        DeviceAuthorizationSettings, DynamicRegistrationSettings, OpenIdConnectSettings,
        PushedAuthorizationSettings, TokenLifetimeSettings,
    };
    use crate::setting::{SettingChanges, SettingsSnapshot};

    #[test]
    fn binds_every_field_to_its_own_key() {
        let settings = OpenIdConnectSettings {
            pushed_authorization: PushedAuthorizationSettings {
                request_ttl_seconds: 120,
                require_pushed_authorization_requests: true,
            },
            oauth_version: OAuthProtocolVersion::V2_1,
            default_access_token_format: AccessTokenFormat::Opaque,
            dynamic_registration: DynamicRegistrationSettings { enabled: true },
            device_authorization: DeviceAuthorizationSettings {
                request_ttl_seconds: 120,
                polling_interval_seconds: 2,
            },
            tokens: TokenLifetimeSettings {
                access_token_lifetime_seconds: 1_800,
                id_token_lifetime_seconds: 900,
                refresh_token_lifetime_days: 14,
                authorization_code_lifetime_seconds: 300,
            },
            default_signing_algorithm: Some(JwaSigningAlgorithm::MlDsa65),
        };

        let snapshot = SettingsSnapshot::default().with_section(&settings);
        assert_eq!(snapshot.section::<OpenIdConnectSettings>(), settings);

        let changes = SettingChanges::default()
            .set_section(&settings)
            .unwrap()
            .entries()
            .to_vec()
            .into_iter()
            .collect::<Vec<_>>();
        for (key, value) in [
            ("openid_connect.oauth_version", json!("2.1")),
            (
                "openid_connect.default_access_token_format",
                json!("opaque"),
            ),
            ("openid_connect.dynamic_registration.enabled", json!(true)),
            (
                "openid_connect.pushed_authorization.request_ttl_seconds",
                json!(120),
            ),
            (
                "openid_connect.device_authorization.polling_interval_seconds",
                json!(2),
            ),
            (
                "openid_connect.tokens.refresh_token_lifetime_days",
                json!(14),
            ),
            (
                "openid_connect.default_signing_algorithm",
                json!("ML-DSA-65"),
            ),
        ] {
            assert!(changes.contains(&(key.to_owned(), value)), "{key}");
        }

        assert_eq!(
            SettingChanges::default()
                .set_section_field(&settings, "dynamic_registration.enabled")
                .unwrap()
                .entries()
                .to_vec()
                .into_iter()
                .collect::<Vec<_>>(),
            vec![(
                "openid_connect.dynamic_registration.enabled".to_owned(),
                json!(true)
            )]
        );
    }
}
