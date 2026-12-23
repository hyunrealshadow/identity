use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::setting::{SettingSection, SettingValidationError};

/// Where this installation, its login application and its management console
/// are served, as given during installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AppSettings {
    /// Domain this installation is served from. It defines the issuer and
    /// every URL the identity service itself owns, such as the device
    /// verification page (`{domain}/device`).
    pub domain: Option<String>,
    /// Origin of the login application, derived from the application URL
    /// (`https://login.example.com/login` becomes `https://login.example.com`).
    ///
    /// The login application owns the user facing pages — sign-in, consent
    /// and device verification — which may live on a different host than the
    /// identity service itself, so its origin is recorded on its own.
    pub login_domain: Option<String>,
    /// Public base URL of the management console, including its deployment path.
    /// Credentials, queries and fragments are forbidden.
    pub console_domain: Option<String>,
    /// Built-in OAuth client used by the login application.
    pub login_client_id: Option<Uuid>,
    /// Public OAuth client provisioned for this installation's management console.
    pub console_client_id: Option<Uuid>,
}

impl SettingSection for AppSettings {
    const PREFIX: &'static str = "app";

    fn validate(&self) -> Result<(), SettingValidationError> {
        let Some(raw) = self.console_domain.as_deref() else {
            return Ok(());
        };
        let url = Url::parse(raw)
            .map_err(|_| SettingValidationError::new("console origin is not a valid URL"))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || url.host_str().is_some_and(|host| host.contains('*'))
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(SettingValidationError::new(
                "console address must use HTTPS without credentials, query or fragment",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use uuid::Uuid;

    use super::AppSettings;
    use crate::{
        install::settings::InstallationSettings,
        setting::{SettingChanges, SettingSection, SettingsSnapshot},
    };

    #[test]
    fn app_and_installation_sections_are_read_independently() {
        let app = AppSettings {
            console_domain: Some("https://console.example.com".to_owned()),
            domain: Some("identity.example.com".to_owned()),
            login_domain: Some("https://login.example.com".to_owned()),
            login_client_id: Some(Uuid::new_v4()),
            console_client_id: Some(Uuid::new_v4()),
        };
        let installation = InstallationSettings {
            initialized: true,
            ..InstallationSettings::default()
        };

        let snapshot = SettingsSnapshot::default()
            .with_section(&app)
            .with_section(&installation);

        assert_eq!(snapshot.section::<AppSettings>(), app);
        assert_eq!(snapshot.section::<InstallationSettings>(), installation);
    }

    #[test]
    fn binds_every_app_key() {
        let app = AppSettings {
            domain: Some("identity.example.com".to_owned()),
            login_domain: Some("https://login.example.com".to_owned()),
            console_domain: Some("https://console.example.com".to_owned()),
            login_client_id: Some(Uuid::new_v4()),
            console_client_id: Some(Uuid::new_v4()),
        };
        let mut keys = SettingChanges::default()
            .set_section(&app)
            .unwrap()
            .entries()
            .to_vec()
            .into_iter()
            .collect::<Vec<_>>();
        keys.sort_by(|a, b| a.0.cmp(&b.0));

        assert_eq!(
            keys,
            vec![
                (
                    "app.console_client_id".to_owned(),
                    json!(app.console_client_id)
                ),
                (
                    "app.console_domain".to_owned(),
                    json!("https://console.example.com")
                ),
                ("app.domain".to_owned(), json!("identity.example.com")),
                ("app.login_client_id".to_owned(), json!(app.login_client_id)),
                (
                    "app.login_domain".to_owned(),
                    json!("https://login.example.com")
                ),
            ]
        );
    }

    #[test]
    fn console_address_validation_allows_paths_but_rejects_unsafe_urls() {
        assert!(AppSettings::default().validate().is_ok());
        for origin in [
            "http://console.example.com",
            "https://user:pass@console.example.com",
            "https://console.example.com?query=1",
            "https://console.example.com#fragment",
        ] {
            let settings = AppSettings {
                console_domain: Some(origin.to_owned()),
                ..AppSettings::default()
            };
            assert!(settings.validate().is_err(), "{origin}");
        }
        let valid = AppSettings {
            console_domain: Some("https://login.example.com/console".to_owned()),
            ..AppSettings::default()
        };
        assert!(valid.validate().is_ok());
    }
}
