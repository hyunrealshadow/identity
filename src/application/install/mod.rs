use std::{fmt, sync::Arc};

use async_trait::async_trait;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use identity_domain::{
    client::{ClientCredentialData, ClientCredentialOid, NewClientCredential},
    key::{
        GeneratedKeyJwk, KeyData, KeyOid, SymmetricKeyAlgorithm, SymmetricKeyData,
        generator::AsymmetricKeySpec,
    },
    secret::Sealed,
    user::normalization::{
        EmailNormalizationError, normalize_email as normalization_normalize_email,
    },
};
use jiff::{SignedDuration, Timestamp};
use rand::{RngExt, rng};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    application::{
        error::{
            AppError,
            codes::{common, install},
        },
        setting::runtime::RefreshableSetting,
    },
    authentication::{
        password::{PasswordHasher, run_password_hashing},
        password_policy,
        password_policy::BreachedPasswordChecker,
    },
    client::credential::seal_credential,
    domain::key::{
        AsymmetricKeyAlgorithm, JwaSigningAlgorithm, KEY_LIFETIME,
        generator::AsymmetricKeyGenerator,
    },
    key::{
        asymmetric::{CertificateGenerator, KeyJwkGenerator},
        runtime::RuntimeKeyRingProvider,
    },
    observability::{BusinessEvent, EventValue, error_outcome, event_sink},
    secret::SecretSealer,
    setting::{
        AppSettings, InstallationSettings, OpenIdConnectSettings, PasswordSettings, Setting,
        SettingChanges,
    },
    user::Password,
};

#[derive(Clone)]
pub struct InstallInput {
    pub username: String,
    pub email: String,
    pub password: String,
    pub domain: String,
    pub application_url: String,
    /// Exact HTTPS origin of the management console, e.g.
    /// `https://console.example.com`.
    pub console_url: String,
    /// The algorithm the first signing key signs with. The installer chooses
    /// it; there is no default.
    pub signing_algorithm: Option<JwaSigningAlgorithm>,
    /// Which key the algorithm signs with when it offers several (EdDSA);
    /// `None` selects its default.
    pub key_algorithm: Option<AsymmetricKeyAlgorithm>,
}

impl fmt::Debug for InstallInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstallInput")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("application_url", &self.application_url)
            .field("console_url", &self.console_url)
            .field("signing_algorithm", &self.signing_algorithm)
            .field("key_algorithm", &self.key_algorithm)
            .finish()
    }
}

pub struct InstallService {
    pub breach_checker: Arc<dyn BreachedPasswordChecker>,
    pub password_hasher: Arc<dyn PasswordHasher>,
    pub installation: Setting<InstallationSettings>,
    pub password: Setting<PasswordSettings>,
    pub settings_refresher: Arc<dyn RefreshableSetting>,
    pub key_generator: Arc<dyn AsymmetricKeyGenerator>,
    pub certificate_generator: Arc<dyn CertificateGenerator>,
    pub jwk_generator: Arc<dyn KeyJwkGenerator>,
    pub sealer: Arc<SecretSealer>,
    pub repository: Arc<dyn InstallRepository>,
    pub runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
    pub cors_origins: Option<Arc<dyn RefreshableSetting>>,
    pub client_secret_lifetime: SignedDuration,
}

/// Everything the storage layer needs to record a fresh installation.
#[derive(Clone)]
pub struct InstallationData {
    pub username: String,
    pub email: String,
    pub password: Password,
    pub user_oid: Uuid,
    pub application_url: Url,
    /// Issuer origin derived from the installation domain.
    pub issuer: Option<Url>,
    /// Console base URL used to provision the protected Console client in the
    /// same transaction.
    pub console_url: Option<Url>,
    pub client_id: Uuid,
    pub console_client_id: Uuid,
    /// The Login client's first secret, sealed.
    pub client_secret: NewClientCredential,
    pub client_secret_lifetime: SignedDuration,
    /// The first signing key, sealed for `key_oid`, and the bindings it
    /// publishes: the chosen algorithm only.
    pub key_oid: KeyOid,
    pub key_data: Sealed<KeyData>,
    pub key_jwks: Vec<GeneratedKeyJwk>,
    /// The first data protection key, sealed for `data_protection_key_oid`.
    pub data_protection_key_oid: KeyOid,
    pub data_protection_key: Sealed<KeyData>,
    /// The installation settings, written in the same transaction.
    pub settings: SettingChanges,
}

impl fmt::Debug for InstallationData {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstallationData")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("user_oid", &self.user_oid)
            .field("application_url", &self.application_url)
            .field("issuer", &self.issuer)
            .field("console_url", &self.console_url)
            .field("client_id", &self.client_id)
            .field("console_client_id", &self.console_client_id)
            .field("client_secret", &self.client_secret)
            .field("client_secret_lifetime", &self.client_secret_lifetime)
            .field("key_oid", &self.key_oid)
            .field("key_data", &self.key_data)
            .field("key_jwks", &self.key_jwks.len())
            .field("data_protection_key_oid", &self.data_protection_key_oid)
            .field("settings", &self.settings)
            .finish()
    }
}

/// Storage port for a complete installation. The implementation writes the
/// first user, its credential, the signing key, the built-in client and the
/// installation settings as one atomic unit.
#[async_trait]
pub trait InstallRepository: Send + Sync {
    async fn create_installation(&self, data: InstallationData) -> Result<(), AppError>;
}

impl InstallService {
    pub fn is_initialized(&self) -> bool {
        self.installation.current().initialized
    }

    #[tracing::instrument(skip_all, name = "install")]
    pub async fn install(&self, input: InstallInput) -> Result<(), AppError> {
        let result = self.install_inner(input).await;

        let event = match &result {
            Ok(()) => BusinessEvent::audit("install.result")
                .outcome("success")
                .attribute("stage", EventValue::Text("completed".to_owned())),
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                BusinessEvent::audit("install.result")
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())))
            }
        };
        event_sink().emit(event);
        result
    }

    async fn install_inner(&self, input: InstallInput) -> Result<(), AppError> {
        if self.is_initialized() {
            return Err(install::error::AlreadyInitialized.into());
        }

        let input = validate_install_input(input)?;
        password_policy::validate_password(
            &input.password,
            &[&input.username, &input.email],
            "password",
        )?;
        let password_settings = self.password.current();
        password_policy::validate_breached_password(
            self.breach_checker.as_ref(),
            &password_settings,
            &input.password,
            "password",
        )
        .await?;

        let hash_options = password_settings.hash_options.clone();
        let password_hasher = Arc::clone(&self.password_hasher);
        let password =
            run_password_hashing(move || password_hasher.hash(&input.password, &hash_options))
                .await?;
        let spec = AsymmetricKeySpec::for_signing(input.signing_algorithm, input.key_algorithm);
        let key_algorithm = spec.algorithm;
        let mut key_data = self.key_generator.generate(&spec)?;
        let now = Timestamp::now();
        let certificate = self.certificate_generator.generate_self_signed(
            &key_data.private_key,
            &input.domain,
            &key_algorithm,
            now,
            now + KEY_LIFETIME,
        )?;
        key_data.certificate = Some(certificate);
        let client_id = Uuid::new_v4();
        let console_client_id = Uuid::new_v4();
        let mut client_secret_bytes = Zeroizing::new([0_u8; 32]);
        rng().fill(client_secret_bytes.as_mut_slice());
        let client_secret = seal_credential(
            &self.sealer,
            ClientCredentialOid::generate(),
            ClientCredentialData::ClientSecret {
                secret: URL_SAFE_NO_PAD.encode(client_secret_bytes.as_slice()),
            },
        )
        .map_err(AppError::internal)?;
        let user_oid = Uuid::new_v4();
        let key_oid = KeyOid::generate();
        // The first key signs with the chosen algorithm only.
        let key_jwks = self.jwk_generator.generate_for(
            &key_data.private_key,
            key_data.certificate.as_deref(),
            &[input.signing_algorithm],
        )?;
        let key_data = self
            .sealer
            .seal_record(key_oid.as_uuid(), KeyData::Asymmetric(key_data))
            .map_err(AppError::internal)?;
        let data_protection_key_oid = KeyOid::generate();
        let mut data_protection_key_bytes = Zeroizing::new([0_u8; 32]);
        rng().fill(data_protection_key_bytes.as_mut_slice());
        let data_protection_key = self
            .sealer
            .seal_record(
                data_protection_key_oid.as_uuid(),
                KeyData::Symmetric(SymmetricKeyData {
                    key: STANDARD.encode(data_protection_key_bytes.as_slice()),
                    algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
                }),
            )
            .map_err(AppError::internal)?;
        let console_domain = input.console_url.to_string();
        let settings = SettingChanges::default()
            .set_section(&AppSettings {
                domain: Some(input.domain.clone()),
                login_domain: login_app_domain(&input.application_url),
                console_domain: Some(console_domain),
                login_client_id: Some(client_id),
                console_client_id: Some(console_client_id),
            })?
            .set_section(&InstallationSettings {
                initialized: true,
                initialized_at: Some(now),
            })?
            .set_section_field(
                &OpenIdConnectSettings {
                    default_signing_algorithm: Some(input.signing_algorithm),
                    ..Default::default()
                },
                "default_signing_algorithm",
            )?;

        self.repository
            .create_installation(InstallationData {
                username: input.username,
                email: input.email,
                password,
                user_oid,
                application_url: input.application_url,
                issuer: Some(input.issuer),
                console_url: Some(input.console_url),
                client_id,
                console_client_id,
                client_secret,
                client_secret_lifetime: self.client_secret_lifetime,
                key_oid,
                key_data,
                key_jwks,
                data_protection_key_oid,
                data_protection_key,
                settings,
            })
            .await?;

        self.settings_refresher.refresh_value().await?;
        self.runtime_key_ring.refresh_value().await?;
        if let Some(cors_origins) = &self.cors_origins {
            cors_origins.refresh_value().await?;
        }

        Ok(())
    }
}

#[derive(Debug)]
struct ValidatedInstallInput {
    username: String,
    email: String,
    password: String,
    domain: String,
    issuer: Url,
    application_url: Url,
    console_url: Url,
    signing_algorithm: JwaSigningAlgorithm,
    key_algorithm: AsymmetricKeyAlgorithm,
}

fn validate_install_input(input: InstallInput) -> Result<ValidatedInstallInput, AppError> {
    let mut validation = common::error::ValidationFailed.into_error();
    let username = collect_field(
        &mut validation,
        "username",
        normalize_required(&input.username, "username"),
    );
    let email = collect_field(&mut validation, "email", normalize_email(&input.email));
    let password = collect_field(
        &mut validation,
        "password",
        if input.password.is_empty() {
            Err(install::error::PasswordRequired.into())
        } else {
            Ok(input.password.clone())
        },
    );
    let domain = collect_field(&mut validation, "domain", normalize_domain(&input.domain));
    let issuer = domain
        .as_deref()
        .and_then(|domain| collect_field(&mut validation, "domain", normalize_issuer_url(domain)));
    let application_url = collect_field(
        &mut validation,
        "application_url",
        normalize_application_url(&input.application_url),
    );
    let console_url = collect_field(
        &mut validation,
        "console_url",
        normalize_console_url(&input.console_url),
    );
    let signing = collect_field(
        &mut validation,
        "signing_algorithm",
        install_signing(input.signing_algorithm, input.key_algorithm),
    );
    if validation
        .validation()
        .is_some_and(|details| !details.is_empty())
    {
        return Err(validation);
    }

    let (
        Some(username),
        Some(email),
        Some(password),
        Some(domain),
        Some(issuer),
        Some(application_url),
        Some(console_url),
        Some((signing_algorithm, key_algorithm)),
    ) = (
        username,
        email,
        password,
        domain,
        issuer,
        application_url,
        console_url,
        signing,
    )
    else {
        return Err(validation);
    };

    Ok(ValidatedInstallInput {
        username,
        email,
        password,
        domain,
        issuer,
        application_url,
        console_url,
        signing_algorithm,
        key_algorithm,
    })
}

/// The issuer keeps the URL rules the discovery document already applies:
/// a bare host is treated as HTTPS and a path is allowed.
fn normalize_issuer_url(domain: &str) -> Result<Url, AppError> {
    let candidate = if domain.contains("://") {
        domain.to_owned()
    } else {
        format!("https://{domain}")
    };
    let url = Url::parse(&candidate).map_err(|_| install::error::DomainInvalid)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.host_str().is_some_and(|host| host.contains('*'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(install::error::DomainInvalid.into());
    }
    Ok(url)
}

/// Installation accepts an HTTPS origin. Console's deployment path is owned
/// by the application and is never supplied by the installer.
fn normalize_console_url(value: &str) -> Result<Url, AppError> {
    if value.trim().is_empty() {
        return Err(install::error::ConsoleUrlRequired.into());
    }
    let mut url = Url::parse(value.trim()).map_err(|_| install::error::ConsoleUrlInvalid)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.host_str().is_some_and(|host| host.contains('*'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(install::error::ConsoleUrlInvalid.into());
    }
    url.set_path("/console");
    Ok(url)
}

fn normalize_application_url(value: &str) -> Result<Url, AppError> {
    let mut url = Url::parse(value.trim()).map_err(|_| install::error::ApplicationUrlInvalid)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.host_str().is_some_and(|host| host.contains('*'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(install::error::ApplicationUrlInvalid.into());
    }
    url.set_path("");
    Ok(url)
}

fn collect_field<T>(
    validation: &mut AppError,
    field: &'static str,
    result: Result<T, AppError>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            validation.push_field_error(field, error);
            None
        }
    }
}

fn normalize_required(value: &str, field: &'static str) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(match field {
            "email" => install::error::EmailRequired.into(),
            "password" => install::error::PasswordRequired.into(),
            "domain" => install::error::DomainRequired.into(),
            _ => install::error::UsernameRequired.into(),
        });
    }

    Ok(value.to_owned())
}

fn normalize_domain(domain: &str) -> Result<String, AppError> {
    let domain = normalize_required(domain, "domain")?.to_lowercase();
    // If the domain contains a scheme (e.g. "https://localhost:5150"), skip
    // the dot-presence check since it is a full URL rather than a bare hostname.
    let is_url = domain.contains("://");
    if domain.contains(' ') || (!is_url && !domain.contains('.')) {
        return Err(install::error::DomainInvalid.into());
    }

    Ok(domain)
}

fn normalize_email(email: &str) -> Result<String, AppError> {
    normalization_normalize_email(email).map_err(|error| match error {
        EmailNormalizationError::Empty => install::error::EmailRequired.into(),
        EmailNormalizationError::InvalidFormat | EmailNormalizationError::InvalidDomain => {
            install::error::EmailInvalid.into()
        }
    })
}

/// Origin of the login application, e.g. `https://login.example.com`.
///
/// Only http(s) URLs have a usable origin; anything else leaves the setting
/// empty; runtime application addresses are read from the installed settings.
fn login_app_domain(application_url: &Url) -> Option<String> {
    matches!(application_url.scheme(), "http" | "https")
        .then(|| application_url.origin().ascii_serialization())
}

/// The chosen algorithm of the first signing key and its key, which must be
/// one the algorithm signs with.
fn install_signing(
    algorithm: Option<JwaSigningAlgorithm>,
    requested: Option<AsymmetricKeyAlgorithm>,
) -> Result<(JwaSigningAlgorithm, AsymmetricKeyAlgorithm), AppError> {
    let algorithm = algorithm.ok_or(install::error::SigningAlgorithmRequired)?;
    let key = algorithm
        .key_algorithm_for_new_key(requested)
        .ok_or_else(|| install::error::UnsupportedAlgorithm::new(algorithm.as_str()))?;
    Ok((algorithm, key))
}

#[cfg(test)]
mod tests {
    use super::{InstallInput, validate_install_input};
    use crate::{
        application::error::{code::AppErrorCode, codes::common::CommonErrorCode},
        domain::key::{AsymmetricKeyAlgorithm, JwaSigningAlgorithm},
    };

    #[test]
    fn install_validation_rejects_a_key_the_algorithm_does_not_sign_with() {
        let error = validate_install_input(install_input(
            JwaSigningAlgorithm::Es256,
            Some(AsymmetricKeyAlgorithm::Ed448),
        ))
        .expect_err("ES256 cannot sign with an Ed448 key");

        assert_eq!(error.code(), CommonErrorCode::ValidationFailed.code());
        let details = error.validation().expect("validation details");
        assert_eq!(
            details
                .fields()
                .iter()
                .map(|field| (field.field(), field.code()))
                .collect::<Vec<_>>(),
            vec![("signing_algorithm", 13009)]
        );
        assert_eq!(details.fields()[0].params().get("algorithm"), Some("ES256"));
    }

    #[test]
    fn install_validation_accepts_every_offered_algorithm_and_key() {
        for algorithm in JwaSigningAlgorithm::all() {
            for key_type in algorithm.key_algorithms() {
                let input = validate_install_input(install_input(*algorithm, Some(*key_type)))
                    .unwrap_or_else(|error| panic!("{algorithm} {key_type:?}: {error}"));
                assert_eq!(input.key_algorithm, *key_type);
            }
        }
        let default = validate_install_input(install_input(JwaSigningAlgorithm::EdDsa, None))
            .expect("the default key type is accepted");
        assert_eq!(default.key_algorithm, AsymmetricKeyAlgorithm::Ed25519);
    }

    fn install_input(
        signing_algorithm: JwaSigningAlgorithm,
        key_algorithm: Option<AsymmetricKeyAlgorithm>,
    ) -> InstallInput {
        InstallInput {
            username: "admin".to_owned(),
            email: "admin@example.com".to_owned(),
            password: "correct horse battery staple".to_owned(),
            domain: "identity.example.com".to_owned(),
            application_url: "https://login.example.com".to_owned(),
            console_url: "https://console.example.com".to_owned(),
            signing_algorithm: Some(signing_algorithm),
            key_algorithm,
        }
    }

    #[test]
    fn install_validation_collects_all_invalid_fields() {
        let error = validate_install_input(InstallInput {
            username: " ".to_owned(),
            email: "not-an-email".to_owned(),
            password: String::new(),
            domain: "invalid domain".to_owned(),
            application_url: "not-a-url".to_owned(),
            console_url: "not-a-url".to_owned(),
            signing_algorithm: None,
            key_algorithm: None,
        })
        .expect_err("invalid form should fail validation");

        assert_eq!(error.code(), CommonErrorCode::ValidationFailed.code());
        let fields = error
            .validation()
            .expect("validation details should be attached")
            .fields();
        assert_eq!(fields.len(), 7);
        assert_eq!(
            fields
                .iter()
                .map(|field| (field.field(), field.code()))
                .collect::<Vec<_>>(),
            vec![
                ("username", 13001),
                ("email", 13006),
                ("password", 13003),
                ("domain", 13005),
                ("application_url", 13010),
                ("console_url", 13012),
                ("signing_algorithm", 13013),
            ]
        );
    }

    #[test]
    fn install_validation_accepts_distinct_issuer_login_and_console_origins() {
        let input = validate_install_input(InstallInput {
            username: "admin".to_owned(),
            email: "admin@example.com".to_owned(),
            password: "correct horse battery staple".to_owned(),
            domain: "identity.example.com".to_owned(),
            application_url: "https://login.example.com".to_owned(),
            console_url: "https://console.example.com".to_owned(),
            signing_algorithm: Some(JwaSigningAlgorithm::Es256),
            key_algorithm: None,
        })
        .expect("three different HTTPS origins are allowed");

        assert_eq!(input.issuer.as_str(), "https://identity.example.com/");
        assert_eq!(input.application_url.as_str(), "https://login.example.com/");
        assert_eq!(
            input.console_url.as_str(),
            "https://console.example.com/console"
        );
    }

    #[test]
    fn install_validation_requires_a_console_origin() {
        let error = validate_install_input(InstallInput {
            console_url: "   ".to_owned(),
            ..install_input(JwaSigningAlgorithm::Es256, None)
        })
        .expect_err("the console origin is required");

        let fields = error.validation().expect("validation details").fields();
        assert_eq!(
            fields
                .iter()
                .map(|field| (field.field(), field.code()))
                .collect::<Vec<_>>(),
            vec![("console_url", 13011)]
        );
    }

    #[test]
    fn install_validation_rejects_unsafe_console_addresses() {
        for console_url in [
            "http://console.example.com",
            "https://user@console.example.com",
            "https://console.example.com/console",
            "https://user:pass@console.example.com",
            "https://console.example.com/console/",
            "https://console.example.com/custom-path",
            "https://console.example.com?query=1",
            "https://console.example.com#fragment",
        ] {
            let error = validate_install_input(InstallInput {
                console_url: console_url.to_owned(),
                ..install_input(JwaSigningAlgorithm::Es256, None)
            })
            .expect_err(console_url);

            let fields = error.validation().expect("validation details").fields();
            assert_eq!(
                fields
                    .iter()
                    .map(|field| (field.field(), field.code()))
                    .collect::<Vec<_>>(),
                vec![("console_url", 13012)],
                "{console_url}"
            );
        }
    }

    #[test]
    fn install_validation_keeps_the_existing_issuer_url_rules() {
        let input = validate_install_input(InstallInput {
            domain: "https://identity.example.com/tenant".to_owned(),
            ..install_input(JwaSigningAlgorithm::Es256, None)
        })
        .expect("the issuer may keep a path, as before");

        assert_eq!(input.issuer.as_str(), "https://identity.example.com/tenant");
    }

    #[test]
    fn install_rejects_untrusted_issuer_and_login_addresses() {
        for value in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/?q=1",
            "https://example.com/#fragment",
            "https://*.example.com",
        ] {
            assert!(
                validate_install_input(InstallInput {
                    domain: value.to_owned(),
                    ..install_input(JwaSigningAlgorithm::Es256, None)
                })
                .is_err(),
                "unsafe issuer: {value}"
            );
            assert!(
                validate_install_input(InstallInput {
                    application_url: value.to_owned(),
                    ..install_input(JwaSigningAlgorithm::Es256, None)
                })
                .is_err(),
                "unsafe login address: {value}"
            );
        }
    }

    #[test]
    fn debug_redacts_install_input_password() {
        let mut input = install_input(JwaSigningAlgorithm::Es256, None);
        input.password = "super-secret-install-password".to_owned();
        assert!(!format!("{input:?}").contains("super-secret-install-password"));
    }
}
