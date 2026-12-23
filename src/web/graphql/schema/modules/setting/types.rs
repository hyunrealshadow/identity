use crate::graphql::schema::scalar::DateTime;
use async_graphql::{InputObject, Object, SimpleObject};
use identity_application::{
    authentication::{
        password::HashOptions,
        settings::{
            ARGON2_MEMORY_COST_RANGE, ARGON2_PARALLELISM_RANGE, ARGON2_TIME_COST_RANGE,
            AuthenticationSettings as AppAuthenticationSettings,
            ELEVATED_AUTHENTICATION_LIFETIME_MINUTES_RANGE, LOCKOUT_DURATION_MINUTES_RANGE,
            LOGIN_LIFETIME_MINUTES_RANGE, MAX_FAILED_ATTEMPTS_RANGE, PASSWORD_HISTORY_COUNT_RANGE,
            PASSWORD_MAX_AGE_DAYS_RANGE, PASSWORD_MIN_LENGTH_RANGE, PasswordSettings,
            RECENT_AUTHENTICATION_LIFETIME_MINUTES_RANGE, SESSION_LIFETIME_HOURS_RANGE,
            SessionSettings as AppSessionSettings, SignInSettings,
        },
    },
    authorization::ManagementTarget,
    openid_connect::settings::{
        ACCESS_TOKEN_LIFETIME_RANGE, AUTHORIZATION_CODE_LIFETIME_RANGE,
        DEVICE_AUTHORIZATION_LIFETIME_RANGE, DEVICE_POLLING_INTERVAL_RANGE,
        DeviceAuthorizationSettings, DynamicRegistrationSettings, ID_TOKEN_LIFETIME_RANGE,
        OpenIdConnectSettings, PUSHED_AUTHORIZATION_LIFETIME_RANGE, PushedAuthorizationSettings,
        REFRESH_TOKEN_LIFETIME_DAYS_RANGE, TokenLifetimeSettings,
    },
    setting::{
        SettingRange,
        management::{
            EditableSettingsView, GeneralSettingsView, InstanceSettingsView, UpdateSettingsCommand,
        },
    },
};
use identity_domain::authorization::ManagementScope;
use uuid::Uuid;

use crate::graphql::schema::{
    access::access,
    management_guard::ManagementGuard,
    modules::client::types::{AccessTokenFormatValue, ClientOAuthVersion},
};

pub(crate) struct InstanceSettings {
    view: InstanceSettingsView,
}

impl From<InstanceSettingsView> for InstanceSettings {
    fn from(view: InstanceSettingsView) -> Self {
        Self { view }
    }
}

#[Object]
impl InstanceSettings {
    /// Where this instance is served. Set at installation; read-only.
    async fn general(&self) -> GeneralSettings {
        GeneralSettings::from(&self.view.general)
    }

    async fn protocol(&self) -> ProtocolSettings {
        ProtocolSettings::from(&self.view.protocol)
    }

    async fn authentication(&self) -> AuthenticationSettings {
        AuthenticationSettings::from(&self.view)
    }

    async fn session(&self) -> SessionSettings {
        SessionSettings::from(&self.view.session)
    }
}

#[derive(SimpleObject)]
pub(crate) struct GeneralSettings {
    issuer: Option<String>,
    login_url: Option<String>,
    console_url: Option<String>,
    initialized_at: Option<DateTime>,
}

impl From<&GeneralSettingsView> for GeneralSettings {
    fn from(view: &GeneralSettingsView) -> Self {
        Self {
            issuer: view.issuer.clone(),
            login_url: view.login_url.clone(),
            console_url: view.console_url.clone(),
            initialized_at: view.initialized_at.map(Into::into),
        }
    }
}

/// Inclusive bounds the instance accepts for one numeric setting.
#[derive(SimpleObject)]
pub(crate) struct IntRange {
    min: i32,
    max: i32,
}

impl From<SettingRange> for IntRange {
    fn from(range: SettingRange) -> Self {
        Self {
            min: i32::try_from(range.min).unwrap_or(i32::MIN),
            max: i32::try_from(range.max).unwrap_or(i32::MAX),
        }
    }
}

fn int(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

pub(crate) struct ProtocolSettings {
    view: EditableSettingsView<OpenIdConnectSettings>,
}

impl From<&EditableSettingsView<OpenIdConnectSettings>> for ProtocolSettings {
    fn from(view: &EditableSettingsView<OpenIdConnectSettings>) -> Self {
        Self { view: view.clone() }
    }
}

#[Object]
impl ProtocolSettings {
    /// OAuth rules for clients without their own override.
    async fn oauth_version(&self) -> ClientOAuthVersion {
        self.view.settings.oauth_version.into()
    }

    /// Access token format for clients without their own override.
    async fn default_access_token_format(&self) -> AccessTokenFormatValue {
        self.view.settings.default_access_token_format.into()
    }

    async fn require_pushed_authorization_requests(&self) -> bool {
        self.view
            .settings
            .pushed_authorization
            .require_pushed_authorization_requests
    }

    async fn pushed_authorization_request_lifetime_seconds(&self) -> i32 {
        int(self.view.settings.pushed_authorization.request_ttl_seconds)
    }

    async fn pushed_authorization_request_lifetime_range(&self) -> IntRange {
        PUSHED_AUTHORIZATION_LIFETIME_RANGE.into()
    }

    async fn device_authorization_request_lifetime_seconds(&self) -> i32 {
        int(self.view.settings.device_authorization.request_ttl_seconds)
    }

    async fn device_authorization_request_lifetime_range(&self) -> IntRange {
        DEVICE_AUTHORIZATION_LIFETIME_RANGE.into()
    }

    async fn device_authorization_polling_interval_seconds(&self) -> i32 {
        int(self
            .view
            .settings
            .device_authorization
            .polling_interval_seconds)
    }

    async fn device_authorization_polling_interval_range(&self) -> IntRange {
        DEVICE_POLLING_INTERVAL_RANGE.into()
    }

    /// Whether anyone may register a client at the registration endpoint.
    async fn dynamic_registration_enabled(&self) -> bool {
        self.view.settings.dynamic_registration.enabled
    }

    async fn access_token_lifetime_seconds(&self) -> i32 {
        int(self.view.settings.tokens.access_token_lifetime_seconds)
    }

    async fn access_token_lifetime_range(&self) -> IntRange {
        ACCESS_TOKEN_LIFETIME_RANGE.into()
    }

    async fn id_token_lifetime_seconds(&self) -> i32 {
        int(self.view.settings.tokens.id_token_lifetime_seconds)
    }

    async fn id_token_lifetime_range(&self) -> IntRange {
        ID_TOKEN_LIFETIME_RANGE.into()
    }

    async fn refresh_token_lifetime_days(&self) -> i32 {
        int(self.view.settings.tokens.refresh_token_lifetime_days)
    }

    async fn refresh_token_lifetime_days_range(&self) -> IntRange {
        REFRESH_TOKEN_LIFETIME_DAYS_RANGE.into()
    }

    async fn authorization_code_lifetime_seconds(&self) -> i32 {
        int(self
            .view
            .settings
            .tokens
            .authorization_code_lifetime_seconds)
    }

    async fn authorization_code_lifetime_range(&self) -> IntRange {
        AUTHORIZATION_CODE_LIFETIME_RANGE.into()
    }

    /// UUID optimistic-lock version of this section.
    async fn version(&self) -> Uuid {
        self.view.version
    }
}

pub(crate) struct AuthenticationSettings {
    view: EditableSettingsView<AppAuthenticationSettings>,
    email_delivery_configured: bool,
}

impl From<&InstanceSettingsView> for AuthenticationSettings {
    fn from(view: &InstanceSettingsView) -> Self {
        Self {
            view: view.authentication.clone(),
            email_delivery_configured: view.email_delivery_configured,
        }
    }
}

#[Object]
impl AuthenticationSettings {
    /// Reject passwords that appear in known breaches.
    async fn breached_password_check_enabled(&self) -> bool {
        self.view.settings.password.breached_check_enabled
    }

    /// Whether sign-in may reveal that an entered email or username has no
    /// account. When false, every identifier continues to the password step
    /// and a failure does not say whether the account or the password was
    /// wrong.
    async fn identifier_enumeration_allowed(&self) -> bool {
        self.view.settings.sign_in.identifier_enumeration_allowed
    }

    /// Whether an account with a verified email address may sign in with a
    /// code or link sent to it. Offered only while email delivery is
    /// configured.
    async fn email_sign_in_enabled(&self) -> bool {
        self.view.settings.sign_in.email_sign_in_enabled
    }

    /// Whether someone who forgot their password may replace it from the
    /// sign-in flow with a link sent to the account's verified email address.
    /// Offered only while email delivery is configured.
    async fn password_reset_enabled(&self) -> bool {
        self.view.settings.sign_in.password_reset_enabled
    }

    /// Whether someone without an account may create one from the sign-in
    /// flow after verifying their email address. Offered only while email
    /// delivery is configured.
    async fn registration_enabled(&self) -> bool {
        self.view.settings.sign_in.registration_enabled
    }

    /// Whether email can be sent, which email sign-in, password reset and
    /// registration need before they can be turned on.
    async fn email_delivery_configured(&self) -> bool {
        self.email_delivery_configured
    }

    /// Days a password stays usable before the next sign-in must replace it.
    /// `0` means passwords do not expire.
    async fn password_max_age_days(&self) -> u32 {
        self.view.settings.password.max_age_days
    }

    async fn password_max_age_days_range(&self) -> IntRange {
        PASSWORD_MAX_AGE_DAYS_RANGE.into()
    }

    /// How many recent passwords, the current one included, a new password
    /// may not repeat. `0` turns the check off.
    async fn password_history_count(&self) -> u32 {
        self.view.settings.password.history_count
    }

    async fn password_history_count_range(&self) -> IntRange {
        PASSWORD_HISTORY_COUNT_RANGE.into()
    }

    async fn password_min_length(&self) -> u32 {
        self.view.settings.password.min_length
    }

    async fn password_min_length_range(&self) -> IntRange {
        PASSWORD_MIN_LENGTH_RANGE.into()
    }

    async fn max_failed_attempts(&self) -> u32 {
        self.view.settings.sign_in.max_failed_attempts
    }

    async fn max_failed_attempts_range(&self) -> IntRange {
        MAX_FAILED_ATTEMPTS_RANGE.into()
    }

    async fn lockout_duration_minutes(&self) -> u32 {
        self.view.settings.sign_in.lockout_duration_minutes
    }

    async fn lockout_duration_minutes_range(&self) -> IntRange {
        LOCKOUT_DURATION_MINUTES_RANGE.into()
    }

    /// Argon2id cost for newly stored password hashes.
    async fn password_hashing(&self) -> PasswordHashing {
        let HashOptions::Argon2(argon2) = &self.view.settings.password.hash_options;
        PasswordHashing {
            time_cost: argon2.time_cost,
            memory_cost_kib: argon2.memory_cost,
            parallelism: argon2.parallelism,
        }
    }

    /// UUID optimistic-lock version of this section.
    async fn version(&self) -> Uuid {
        self.view.version
    }
}

pub(crate) struct PasswordHashing {
    time_cost: u32,
    memory_cost_kib: u32,
    parallelism: u32,
}

#[Object]
impl PasswordHashing {
    async fn time_cost(&self) -> u32 {
        self.time_cost
    }

    async fn time_cost_range(&self) -> IntRange {
        ARGON2_TIME_COST_RANGE.into()
    }

    async fn memory_cost_kib(&self) -> u32 {
        self.memory_cost_kib
    }

    async fn memory_cost_kib_range(&self) -> IntRange {
        ARGON2_MEMORY_COST_RANGE.into()
    }

    async fn parallelism(&self) -> u32 {
        self.parallelism
    }

    async fn parallelism_range(&self) -> IntRange {
        ARGON2_PARALLELISM_RANGE.into()
    }
}

pub(crate) struct SessionSettings {
    view: EditableSettingsView<AppSessionSettings>,
}

impl From<&EditableSettingsView<AppSessionSettings>> for SessionSettings {
    fn from(view: &EditableSettingsView<AppSessionSettings>) -> Self {
        Self { view: view.clone() }
    }
}

#[Object]
impl SessionSettings {
    async fn session_lifetime_hours(&self) -> u32 {
        self.view.settings.lifetime_hours
    }

    async fn session_lifetime_hours_range(&self) -> IntRange {
        SESSION_LIFETIME_HOURS_RANGE.into()
    }

    async fn elevated_authentication_lifetime_minutes(&self) -> u32 {
        self.view.settings.elevated_authentication_lifetime_minutes
    }

    async fn elevated_authentication_lifetime_minutes_range(&self) -> IntRange {
        ELEVATED_AUTHENTICATION_LIFETIME_MINUTES_RANGE.into()
    }

    async fn recent_authentication_lifetime_minutes(&self) -> u32 {
        self.view.settings.recent_authentication_lifetime_minutes
    }

    async fn recent_authentication_lifetime_minutes_range(&self) -> IntRange {
        RECENT_AUTHENTICATION_LIFETIME_MINUTES_RANGE.into()
    }

    async fn login_lifetime_minutes(&self) -> u32 {
        self.view.settings.login_lifetime_minutes
    }

    async fn login_lifetime_minutes_range(&self) -> IntRange {
        LOGIN_LIFETIME_MINUTES_RANGE.into()
    }

    /// UUID optimistic-lock version of this section.
    async fn version(&self) -> Uuid {
        self.view.version
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct UpdateProtocolSettingsInput {
    pub oauth_version: ClientOAuthVersion,
    pub default_access_token_format: AccessTokenFormatValue,
    pub require_pushed_authorization_requests: bool,
    pub pushed_authorization_request_lifetime_seconds: i32,
    pub device_authorization_request_lifetime_seconds: i32,
    pub device_authorization_polling_interval_seconds: i32,
    pub dynamic_registration_enabled: bool,
    pub access_token_lifetime_seconds: i32,
    pub id_token_lifetime_seconds: i32,
    pub refresh_token_lifetime_days: i32,
    pub authorization_code_lifetime_seconds: i32,
    pub expected_version: Uuid,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

impl UpdateProtocolSettingsInput {
    pub(super) fn into_command(self) -> UpdateSettingsCommand<OpenIdConnectSettings> {
        UpdateSettingsCommand {
            settings: OpenIdConnectSettings {
                oauth_version: self.oauth_version.into(),
                default_access_token_format: self.default_access_token_format.into(),
                pushed_authorization: PushedAuthorizationSettings {
                    require_pushed_authorization_requests: self
                        .require_pushed_authorization_requests,
                    request_ttl_seconds: self.pushed_authorization_request_lifetime_seconds.into(),
                },
                device_authorization: DeviceAuthorizationSettings {
                    request_ttl_seconds: self.device_authorization_request_lifetime_seconds.into(),
                    polling_interval_seconds: self
                        .device_authorization_polling_interval_seconds
                        .into(),
                },
                dynamic_registration: DynamicRegistrationSettings {
                    enabled: self.dynamic_registration_enabled,
                },
                tokens: TokenLifetimeSettings {
                    access_token_lifetime_seconds: self.access_token_lifetime_seconds.into(),
                    id_token_lifetime_seconds: self.id_token_lifetime_seconds.into(),
                    refresh_token_lifetime_days: self.refresh_token_lifetime_days.into(),
                    authorization_code_lifetime_seconds: self
                        .authorization_code_lifetime_seconds
                        .into(),
                },
                default_signing_algorithm: None,
            },
            expected_version: self.expected_version,
            client_mutation_id: self.client_mutation_id,
        }
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct PasswordHashingInput {
    pub time_cost: u32,
    pub memory_cost_kib: u32,
    pub parallelism: u32,
}

#[derive(Clone, InputObject)]
pub(crate) struct UpdateAuthenticationSettingsInput {
    pub breached_password_check_enabled: bool,
    pub identifier_enumeration_allowed: bool,
    pub email_sign_in_enabled: bool,
    pub password_reset_enabled: bool,
    pub registration_enabled: bool,
    pub password_max_age_days: u32,
    pub password_history_count: u32,
    pub password_min_length: u32,
    pub max_failed_attempts: u32,
    pub lockout_duration_minutes: u32,
    pub password_hashing: PasswordHashingInput,
    pub expected_version: Uuid,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

impl UpdateAuthenticationSettingsInput {
    pub(super) fn into_command(self) -> UpdateSettingsCommand<AppAuthenticationSettings> {
        let hashing = self.password_hashing;
        UpdateSettingsCommand {
            settings: AppAuthenticationSettings {
                password: PasswordSettings {
                    hash_options: HashOptions::argon2id(
                        hashing.time_cost,
                        hashing.memory_cost_kib,
                        hashing.parallelism,
                    ),
                    breached_check_enabled: self.breached_password_check_enabled,
                    max_age_days: self.password_max_age_days,
                    history_count: self.password_history_count,
                    min_length: self.password_min_length,
                },
                sign_in: SignInSettings {
                    identifier_enumeration_allowed: self.identifier_enumeration_allowed,
                    email_sign_in_enabled: self.email_sign_in_enabled,
                    password_reset_enabled: self.password_reset_enabled,
                    registration_enabled: self.registration_enabled,
                    max_failed_attempts: self.max_failed_attempts,
                    lockout_duration_minutes: self.lockout_duration_minutes,
                },
            },
            expected_version: self.expected_version,
            client_mutation_id: self.client_mutation_id,
        }
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct UpdateSessionSettingsInput {
    pub session_lifetime_hours: u32,
    pub elevated_authentication_lifetime_minutes: u32,
    pub recent_authentication_lifetime_minutes: u32,
    pub login_lifetime_minutes: u32,
    pub expected_version: Uuid,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

impl UpdateSessionSettingsInput {
    pub(super) fn into_command(self) -> UpdateSettingsCommand<AppSessionSettings> {
        UpdateSettingsCommand {
            settings: AppSessionSettings {
                lifetime_hours: self.session_lifetime_hours,
                elevated_authentication_lifetime_minutes: self
                    .elevated_authentication_lifetime_minutes,
                recent_authentication_lifetime_minutes: self.recent_authentication_lifetime_minutes,
                login_lifetime_minutes: self.login_lifetime_minutes,
            },
            expected_version: self.expected_version,
            client_mutation_id: self.client_mutation_id,
        }
    }
}

pub(crate) struct InstanceSettingsPayload {
    settings: InstanceSettingsView,
    client_mutation_id: Option<String>,
}

impl InstanceSettingsPayload {
    pub(crate) fn new(settings: InstanceSettingsView, client_mutation_id: Option<String>) -> Self {
        Self {
            settings,
            client_mutation_id,
        }
    }
}

#[Object]
impl InstanceSettingsPayload {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsRead))
    )]
    async fn settings(&self) -> Option<InstanceSettings> {
        Some(InstanceSettings::from(self.settings.clone()))
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}
