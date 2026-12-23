use std::sync::Arc;

use identity_application::{
    audit::AuditQueryService,
    authentication::{
        account::AccountService,
        login::LoginService,
        mfa::MfaService,
        passkey::PasskeyService,
        session::SessionService,
        settings::{AuthenticationSettingsService, SessionSettings},
    },
    authorization::ManagementAccessService,
    client::ClientManagementService,
    console::ConsoleRuntimeService,
    data_protection::DataProtector,
    email::management::EmailSettingsService,
    install::InstallService,
    instance_overview::InstanceOverviewService,
    key::{
        asymmetric::AsymmetricKeyService, management::KeyManagementService,
        rotation::KeyRotationService,
    },
    observability::EventSink,
    openid_connect::{
        authorize::AuthorizeService, device::DeviceAuthorizationService,
        key_coverage::ClientKeyCoverageService, login_runtime::LoginRuntimeService,
        logout::LogoutService, par::PushedAuthorizationService, provider::OpenIdProviderService,
        registration::DynamicClientRegistrationService, settings::ProtocolSettingsService,
        token::TokenService, user_info::UserInfoService,
    },
    pseudonym::PseudonymService,
    rbac::{GroupManagementService, RbacManagementService},
    setting::{AppSettings, Setting, management::InstanceSettingService},
    user::{invitation::InvitationService, management::UserManagementService},
};
use identity_domain::protocol::WorkloadAuthenticator;

/// The composed application services. `identity-boot` assembles them.
pub struct AppServices {
    pub management_access: ManagementAccessService,
    pub login: LoginService,
    pub passkey: Arc<PasskeyService>,
    pub account: AccountService,
    pub session: SessionService,
    pub mfa: Arc<MfaService>,
    pub key: Arc<AsymmetricKeyService>,
    pub key_rotation: KeyRotationService,
    pub key_management: KeyManagementService,
    pub pseudonym: PseudonymService,
    pub instance_setting: InstanceSettingService,
    pub protocol_settings: ProtocolSettingsService,
    pub authentication_settings: AuthenticationSettingsService,
    pub email_settings: EmailSettingsService,
    pub install: InstallService,
    pub audit_query: AuditQueryService,
    pub instance_overview: InstanceOverviewService,
    pub user_management: UserManagementService,
    pub invitation: InvitationService,
    pub rbac_management: RbacManagementService,
    pub group_management: GroupManagementService,
    pub client_management: ClientManagementService,
    pub oidc: OpenIdProviderService,
    pub oidc_authorize: AuthorizeService,
    pub pushed_authorization: PushedAuthorizationService,
    pub oidc_token: TokenService,
    pub oidc_logout: LogoutService,
    pub user_info: UserInfoService,
    pub dynamic_client_registration: DynamicClientRegistrationService,
    pub device_authorization: DeviceAuthorizationService,
    pub login_runtime: LoginRuntimeService,
    pub console_runtime: ConsoleRuntimeService,
    pub client_key_coverage: ClientKeyCoverageService,
    pub workload_authenticator: Arc<dyn WorkloadAuthenticator>,
    pub secret_sealer: Arc<identity_application::secret::SecretSealer>,
    pub secret_maintenance: Arc<identity_application::secret::SecretMaintenance>,
    pub data_protector: Arc<dyn DataProtector>,
    pub app_settings: Setting<AppSettings>,
    pub session_settings: Setting<SessionSettings>,
    pub email_sender: Arc<dyn identity_application::email::EmailSender>,
    pub email_queue: crate::email::EmailQueue,
    pub events: Arc<dyn EventSink>,
}

impl AppServices {
    #[must_use]
    pub fn passkey(&self) -> &PasskeyService {
        &self.passkey
    }

    #[must_use]
    pub fn login(&self) -> &LoginService {
        &self.login
    }

    #[must_use]
    pub fn session(&self) -> &SessionService {
        &self.session
    }

    #[must_use]
    pub fn account(&self) -> &AccountService {
        &self.account
    }

    /// Key event and audit sink. Business use cases should receive this sink
    /// at construction; the accessor exists for adapters that must emit an
    /// audit fact at the boundary.
    #[must_use]
    pub fn events(&self) -> &Arc<dyn EventSink> {
        &self.events
    }

    #[must_use]
    pub fn mfa(&self) -> &MfaService {
        &self.mfa
    }

    #[must_use]
    pub fn key(&self) -> &AsymmetricKeyService {
        &self.key
    }

    #[must_use]
    pub fn key_rotation(&self) -> &KeyRotationService {
        &self.key_rotation
    }

    #[must_use]
    pub fn pseudonym(&self) -> &PseudonymService {
        &self.pseudonym
    }

    #[must_use]
    pub fn key_management(&self) -> &KeyManagementService {
        &self.key_management
    }

    #[must_use]
    pub fn instance_setting(&self) -> &InstanceSettingService {
        &self.instance_setting
    }

    #[must_use]
    pub fn protocol_settings(&self) -> &ProtocolSettingsService {
        &self.protocol_settings
    }

    #[must_use]
    pub fn authentication_settings(&self) -> &AuthenticationSettingsService {
        &self.authentication_settings
    }

    #[must_use]
    pub fn email_settings(&self) -> &EmailSettingsService {
        &self.email_settings
    }

    #[must_use]
    pub fn install(&self) -> &InstallService {
        &self.install
    }

    #[must_use]
    pub fn audit_query(&self) -> &AuditQueryService {
        &self.audit_query
    }

    #[must_use]
    pub fn instance_overview(&self) -> &InstanceOverviewService {
        &self.instance_overview
    }

    #[must_use]
    pub fn invitation(&self) -> &InvitationService {
        &self.invitation
    }

    pub fn user_management(&self) -> &UserManagementService {
        &self.user_management
    }

    #[must_use]
    pub fn rbac_management(&self) -> &RbacManagementService {
        &self.rbac_management
    }

    #[must_use]
    pub fn group_management(&self) -> &GroupManagementService {
        &self.group_management
    }

    #[must_use]
    pub fn client_management(&self) -> &ClientManagementService {
        &self.client_management
    }

    #[must_use]
    pub fn oidc(&self) -> &OpenIdProviderService {
        &self.oidc
    }

    #[must_use]
    pub fn oidc_authorize(&self) -> &AuthorizeService {
        &self.oidc_authorize
    }

    #[must_use]
    pub fn pushed_authorization(&self) -> &PushedAuthorizationService {
        &self.pushed_authorization
    }

    pub fn oidc_token(&self) -> &TokenService {
        &self.oidc_token
    }

    #[must_use]
    pub fn oidc_logout(&self) -> &LogoutService {
        &self.oidc_logout
    }

    #[must_use]
    pub fn user_info(&self) -> &UserInfoService {
        &self.user_info
    }

    #[must_use]
    pub fn dynamic_client_registration(&self) -> &DynamicClientRegistrationService {
        &self.dynamic_client_registration
    }

    #[must_use]
    pub fn oidc_device_authorization(&self) -> &DeviceAuthorizationService {
        &self.device_authorization
    }

    #[must_use]
    pub fn login_runtime(&self) -> &LoginRuntimeService {
        &self.login_runtime
    }

    #[must_use]
    pub fn console_runtime(&self) -> &ConsoleRuntimeService {
        &self.console_runtime
    }

    #[must_use]
    pub fn client_key_coverage(&self) -> &ClientKeyCoverageService {
        &self.client_key_coverage
    }

    #[must_use]
    pub fn workload_authenticator(&self) -> &Arc<dyn WorkloadAuthenticator> {
        &self.workload_authenticator
    }

    #[must_use]
    /// Seals and opens secrets at rest.
    pub fn secret_sealer(&self) -> &Arc<identity_application::secret::SecretSealer> {
        &self.secret_sealer
    }

    #[must_use]
    /// Rewraps secrets off retired key encryption keys and reports key use.
    pub fn secret_maintenance(&self) -> &Arc<identity_application::secret::SecretMaintenance> {
        &self.secret_maintenance
    }

    #[must_use]
    /// Delivers queued email.
    pub fn email_sender(&self) -> &Arc<dyn identity_application::email::EmailSender> {
        &self.email_sender
    }

    /// Writes and opens queued email.
    pub fn email_queue(&self) -> &crate::email::EmailQueue {
        &self.email_queue
    }

    pub fn data_protector(&self) -> &Arc<dyn DataProtector> {
        &self.data_protector
    }

    #[must_use]
    pub fn app_settings(&self) -> &Setting<AppSettings> {
        &self.app_settings
    }

    #[must_use]
    pub fn session_settings(&self) -> &Setting<SessionSettings> {
        &self.session_settings
    }

    #[must_use]
    pub fn management_access(&self) -> &ManagementAccessService {
        &self.management_access
    }
}
