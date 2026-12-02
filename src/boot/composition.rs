//! Composition of every application service with its adapters.

use std::{error::Error as StdError, sync::Arc};

use identity_application::{
    audit::AuditQueryService,
    authentication::{
        account::AccountService,
        email_verification::EmailVerificationDependencies,
        login::{
            LoginEmailDependencies, LoginMfaEnrollmentDependencies, LoginService, LoginSettings,
        },
        mfa::MfaService,
        passkey::PasskeyService,
        session::SessionService,
    },
    authorization::ManagementAccessService,
    client::ClientManagementService,
    console::ConsoleRuntimeService,
    data_protection::DataProtectorImpl,
    install::InstallService,
    instance_overview::InstanceOverviewService,
    key::{
        asymmetric::AsymmetricKeyService, management::KeyManagementService,
        rotation::KeyRotationService,
    },
    openid_connect::{
        authorize::{AuthorizeService, AuthorizeServiceDependencies},
        client_authentication::{ClientAuthenticator, ClientAuthenticatorDependencies},
        device::{DeviceAuthorizationService, DeviceAuthorizationServiceDependencies},
        key_coverage::ClientKeyCoverageService,
        login_runtime::LoginRuntimeService,
        logout::{LogoutService, LogoutServiceDependencies},
        par::PushedAuthorizationService,
        provider::{OpenIdProviderPorts, OpenIdProviderService, OpenIdProviderSettings},
        registration::DynamicClientRegistrationService,
        token::{TokenService, TokenServiceDependencies},
        user_info::{UserInfoService, UserInfoServiceDependencies},
    },
    rbac::{GroupManagementService, RbacManagementService},
    setting::{
        AppSettings, EmailPolicySettings, InstallationSettings, OpenIdConnectSettings,
        PasswordSettings, email::EmailManagementDependencies, management::InstanceSettingService,
    },
    user::{
        invitation::{InvitationDelivery, InvitationService},
        management::{UserInvitations, UserManagementService},
        security_notification::SecurityNotifier,
    },
};
use identity_domain::{
    openid_connect::{
        BUILTIN_CLIENT_SECRET_LIFETIME, OpenIdConnectClientRegistrationRepository,
        WorkloadAuthenticator,
    },
    rbac::RbacAuthorizationRepository,
};
type Error = Box<dyn StdError + Send + Sync>;
use sea_orm::DatabaseConnection;

use identity_infrastructure::{
    auth::{
        breached_password::PwnedPasswordChecker, otp::TotpVerifierImpl,
        passkey::WebAuthnAuthenticator, password::PasswordHasherImpl,
        workload::build_workload_authenticator,
    },
    config::WorkloadsConfig,
    crypto::{
        certificate_generator::CertificateGeneratorImpl,
        client_public_key::ClientPublicKeyReaderImpl,
        data_protection::XChaCha20DataProtectionCipher, key::AsymmetricKeyGeneratorImpl,
        key_jwk::KeyJwkGeneratorImpl, key_rotation::KeyRotationMaterialGeneratorImpl,
        signing_algorithm::SigningAlgorithmDetectorImpl,
    },
    database::{
        repository::{
            audit_query::AuditQueryRepositoryImpl, authorization::AuthorizationRepositoryImpl,
            challenge::ChallengeRepositoryImpl,
            client_authorization::ClientAuthorizationRepositoryImpl,
            client_management::ClientManagementRepositoryImpl,
            device_authorization::DeviceAuthorizationRepositoryImpl,
            email_verification::EmailVerificationRepositoryImpl,
            group_management::GroupManagementRepositoryImpl, install::InstallRepositoryImpl,
            instance_overview::InstanceOverviewRepositoryImpl,
            instance_setting::InstanceSettingRepositoryImpl, key::KeyRepositoryImpl,
            key_jwk::KeyJwkRepositoryImpl, key_management::KeyManagementRepositoryImpl,
            key_rotation::KeyRotationRepositoryImpl, login::LoginRepositoryImpl,
            login_runtime::LoginRuntimeRepositoryImpl, oauth_resource::OAuthResourceRepositoryImpl,
            openid_connect::OpenIdConnectClientRepositoryImpl,
            openid_connect_credential::OpenIdConnectCredentialRepositoryImpl,
            rbac_authorization::RbacAuthorizationRepositoryImpl,
            rbac_management::RbacManagementRepositoryImpl,
            registration::RegistrationRepositoryImpl, scope_catalog::ScopeCatalogRepositoryImpl,
            session::SessionRepositoryImpl, user::UserRepositoryImpl,
            user_credential::UserCredentialRepositoryImpl,
            user_invitation::UserInvitationRepositoryImpl,
            user_management::UserManagementRepositoryImpl,
        },
        seed::console::ConsoleClientSeedConfig,
    },
    observability::events::sink,
    openid_connect::{
        backchannel_logout::HttpBackChannelLogoutSender,
        remote::{
            HttpRemoteDocumentFetcher, conformance_allows_invalid_certs, conformance_mode_active,
        },
    },
    services::AppServices,
    settings::AppRuntimeSettings,
};

/// Services without configured workloads, for integration tests.
pub fn services_from_db(
    db: DatabaseConnection,
    settings: &AppRuntimeSettings,
) -> Result<AppServices, Error> {
    let workload_authenticator = build_workload_authenticator(&WorkloadsConfig::default())?;
    build_services(db, settings, workload_authenticator, None)
}

/// Compose every application service. Stateless dependencies are built once
/// and shared. `console_installation` provisions the Console client when
/// the instance is installed.
pub fn build_services(
    db: DatabaseConnection,
    settings: &AppRuntimeSettings,
    workload_authenticator: Arc<dyn WorkloadAuthenticator>,
    console_installation: Option<ConsoleClientSeedConfig>,
) -> Result<AppServices, Error> {
    let remote_fetcher: Arc<
        dyn identity_application::openid_connect::remote::RemoteDocumentFetcher,
    > = Arc::new(HttpRemoteDocumentFetcher::request_uri_default()?);
    let backchannel_sender = Arc::new(HttpBackChannelLogoutSender::new(
        conformance_allows_invalid_certs(),
        conformance_mode_active(),
    )?);
    let key_repo = Arc::new(KeyRepositoryImpl::new(db.clone()));
    let key_jwk_repo = Arc::new(KeyJwkRepositoryImpl::new(db.clone()));
    let signing_algorithm_detector = Arc::new(SigningAlgorithmDetectorImpl);
    let key_jwk_generator = Arc::new(KeyJwkGeneratorImpl);
    let data_protector = Arc::new(DataProtectorImpl::new(
        settings.key_ring(),
        Arc::new(XChaCha20DataProtectionCipher),
    ));
    let scope_catalog = Arc::new(ScopeCatalogRepositoryImpl::new(db.clone()));
    let oidc_client_repo = Arc::new(OpenIdConnectClientRepositoryImpl::new(db.clone()));
    let oidc_client_registration_repo: Arc<dyn OpenIdConnectClientRegistrationRepository> =
        oidc_client_repo.clone();
    let oauth_resource_repo = Arc::new(OAuthResourceRepositoryImpl::new(db.clone()));
    let oidc_credential_repo = Arc::new(OpenIdConnectCredentialRepositoryImpl::new(db.clone()));
    let user_credential_repo = Arc::new(UserCredentialRepositoryImpl::new(db.clone()));
    let user_repo = Arc::new(UserRepositoryImpl::new(db.clone()));
    let session_repo = Arc::new(SessionRepositoryImpl::new(db.clone()));
    let login_repo = Arc::new(LoginRepositoryImpl::new(db.clone()));
    let device_repo = Arc::new(DeviceAuthorizationRepositoryImpl::new(db.clone()));
    let invitation_repo = Arc::new(UserInvitationRepositoryImpl::new(db.clone()));
    let totp = Arc::new(TotpVerifierImpl);
    let password_hasher = Arc::new(PasswordHasherImpl::new());
    let key_generator = Arc::new(AsymmetricKeyGeneratorImpl);
    let rotation_material = Arc::new(KeyRotationMaterialGeneratorImpl);
    let email_sender: Arc<dyn identity_application::email::EmailSender> =
        Arc::new(identity_infrastructure::email::SmtpEmailSender::new()?);
    let email_renderer: Arc<dyn identity_application::email::EmailTemplateRenderer> =
        Arc::new(identity_infrastructure::email::TeraEmailTemplateRenderer);
    let email_queue = identity_infrastructure::email::EmailQueue::new(data_protector.clone());
    let security_notifier = Arc::new(SecurityNotifier {
        users: user_repo.clone(),
        renderer: Arc::clone(&email_renderer),
        app: settings.setting(),
        email: settings.email_settings(),
        outbox: Arc::new(identity_infrastructure::email::EmailOutbox::new(
            db.clone(),
            email_queue.clone(),
        )),
    });

    let events = sink();
    let authorization = Arc::new(AuthorizationRepositoryImpl::new(db.clone()));
    let breach_checker = Arc::new(PwnedPasswordChecker::new()?);
    // Challenges sent by email are queued with it.
    let challenge_repo =
        Arc::new(ChallengeRepositoryImpl::new(db.clone()).with_email_queue(email_queue.clone()));
    let passkey = Arc::new(
        PasskeyService::new(
            user_credential_repo.clone(),
            challenge_repo.clone(),
            Arc::new(WebAuthnAuthenticator::new(
                settings.setting::<AppSettings>(),
            )),
        )
        .with_events(Arc::clone(&events))
        .with_notifier(Arc::clone(&security_notifier)),
    );

    let mfa = Arc::new(
        MfaService::new(
            user_credential_repo.clone(),
            totp.clone(),
            totp.clone(),
            data_protector.clone(),
            password_hasher.clone(),
        )
        .with_events(Arc::clone(&events))
        .with_notifier(Arc::clone(&security_notifier)),
    );

    let rbac_authorization_repo: Arc<dyn RbacAuthorizationRepository> =
        Arc::new(RbacAuthorizationRepositoryImpl::new(db.clone()));

    let client_authorization_repo = Arc::new(ClientAuthorizationRepositoryImpl::new(db.clone()));
    let oidc_provider = Arc::new(
        OpenIdProviderService::new(
            OpenIdProviderSettings {
                app: settings.setting(),
                installation: settings.setting(),
                oidc: settings.setting(),
                session: settings.setting(),
            },
            OpenIdProviderPorts {
                resource_repo: oauth_resource_repo.clone(),
                rbac_authorization_repo: rbac_authorization_repo.clone(),
                scope_catalog: scope_catalog.clone(),
            },
        )
        .with_key_repo(key_repo.clone())
        .with_key_jwk_repo(key_jwk_repo.clone())
        .with_signing_algorithm_detector(signing_algorithm_detector.clone()),
    );
    let oidc_authorize = AuthorizeService::new(AuthorizeServiceDependencies {
        client_repo: oidc_client_repo.clone(),
        credential_repo: oidc_credential_repo.clone(),
        client_authorization_repo: client_authorization_repo.clone(),
        login_repo: login_repo.clone(),
        user_repo: user_repo.clone(),
        key_repo: key_repo.clone(),
        key_jwk_repo: key_jwk_repo.clone(),
        provider_service: Arc::clone(&oidc_provider),
        signing_algorithm_detector: signing_algorithm_detector.clone(),
        data_protector: data_protector.clone(),
        remote_fetcher: Arc::clone(&remote_fetcher),
        scope_catalog: scope_catalog.clone(),
        session_repo: session_repo.clone(),
        management_authority_repo: authorization.clone(),
        rbac_authorization_repo: rbac_authorization_repo.clone(),
    })
    .with_runtime_key_ring(settings.key_ring())
    .with_events(Arc::clone(&events));
    let client_authenticator = Arc::new(
        ClientAuthenticator::new(ClientAuthenticatorDependencies {
            client_repo: oidc_client_repo.clone(),
            credential_repo: oidc_credential_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
        })
        .with_remote_fetcher(Arc::clone(&remote_fetcher)),
    );
    let key_service = Arc::new(
        AsymmetricKeyService::new(
            key_repo.clone(),
            key_generator.clone(),
            key_jwk_generator.clone(),
            Some(key_jwk_repo.clone()),
        )
        .with_runtime_key_ring(settings.key_ring()),
    );
    Ok(AppServices {
        management_access: ManagementAccessService::new(
            authorization.clone(),
            oauth_resource_repo.clone(),
        )
        .with_session_settings(settings.setting()),
        passkey: passkey.clone(),
        login: LoginService::new(
            user_repo.clone(),
            user_credential_repo.clone(),
            session_repo.clone(),
            login_repo.clone(),
            password_hasher.clone(),
            totp.clone(),
            LoginSettings {
                password: settings.setting(),
                sign_in: settings.setting(),
                session: settings.setting(),
                email: settings.email_settings(),
            },
        )
        .with_breach_checker(breach_checker.clone())
        .with_passkeys(passkey)
        .with_mfa_enrollment(LoginMfaEnrollmentDependencies {
            mfa: Arc::clone(&mfa),
            challenges: challenge_repo.clone(),
        })
        .with_email(LoginEmailDependencies {
            challenges: challenge_repo,
            renderer: Arc::clone(&email_renderer),
            protector: data_protector.clone(),
        })
        .with_registration(Arc::new(RegistrationRepositoryImpl::new(db.clone())))
        .with_notifier(Arc::clone(&security_notifier))
        .with_events(Arc::clone(&events)),
        session: SessionService::new(session_repo.clone())
            .with_data_protector(data_protector.clone())
            .with_events(Arc::clone(&events)),
        account: AccountService::new(user_repo.clone())
            .with_email_verification(EmailVerificationDependencies {
                repository: Arc::new(EmailVerificationRepositoryImpl::new(
                    db.clone(),
                    email_queue.clone(),
                )),
                renderer: Arc::clone(&email_renderer),
                app: settings.setting(),
                email: settings.email_settings(),
            })
            .with_events(Arc::clone(&events)),
        mfa,
        key: key_service.clone(),
        key_rotation: KeyRotationService::new(
            Arc::new(KeyRotationRepositoryImpl::new(db.clone())),
            rotation_material.clone(),
            settings.key_ring(),
        ),
        key_management: KeyManagementService::new(
            Arc::new(KeyManagementRepositoryImpl::new(db.clone())),
            rotation_material.clone(),
            key_generator.clone(),
            key_jwk_generator.clone(),
            settings.key_ring(),
            data_protector.clone(),
        )
        .with_events(Arc::clone(&events)),
        instance_setting: InstanceSettingService::new(
            Arc::new(InstanceSettingRepositoryImpl::new(
                db.clone(),
                settings.registry(),
            )),
            settings.store(),
        )
        .with_email(EmailManagementDependencies {
            renderer: Arc::clone(&email_renderer),
            sender: Arc::clone(&email_sender),
        })
        .with_events(Arc::clone(&events)),
        install: InstallService {
            breach_checker: breach_checker.clone(),
            password_hasher: password_hasher.clone(),
            installation: settings.setting(),
            password: settings.setting(),
            settings_refresher: settings.store(),
            key_generator: key_generator.clone(),
            certificate_generator: Arc::new(CertificateGeneratorImpl),
            repository: Arc::new(
                InstallRepositoryImpl::new(db.clone())
                    .with_console_client_config(console_installation),
            ),
            runtime_key_ring: settings.key_ring(),
            cors_origins: Some(settings.cors_origins()),
            client_secret_lifetime: BUILTIN_CLIENT_SECRET_LIFETIME,
        },
        audit_query: AuditQueryService::new(
            Arc::new(AuditQueryRepositoryImpl::new(db.clone())),
            data_protector.clone(),
        ),
        instance_overview: InstanceOverviewService::new(Arc::new(
            InstanceOverviewRepositoryImpl::new(db.clone()),
        )),
        user_management: UserManagementService::new(
            Arc::new(
                UserManagementRepositoryImpl::new(db.clone()).with_email_queue(email_queue.clone()),
            ),
            password_hasher.clone(),
            breach_checker.clone(),
            settings.setting::<PasswordSettings>(),
            settings.setting::<EmailPolicySettings>(),
            data_protector.clone(),
        )
        .with_invitations(UserInvitations {
            delivery: InvitationDelivery {
                renderer: Arc::clone(&email_renderer),
                app: settings.setting(),
                email: settings.email_settings(),
            },
            repository: invitation_repo.clone(),
        })
        .with_notifier(Arc::clone(&security_notifier))
        .with_events(Arc::clone(&events)),
        invitation: InvitationService::new(
            invitation_repo.clone(),
            password_hasher.clone(),
            breach_checker.clone(),
            settings.setting::<PasswordSettings>(),
        )
        .with_events(Arc::clone(&events)),
        rbac_management: RbacManagementService::new(
            Arc::new(RbacManagementRepositoryImpl::new(db.clone())),
            data_protector.clone(),
        )
        .with_events(Arc::clone(&events)),
        group_management: GroupManagementService::new(
            Arc::new(GroupManagementRepositoryImpl::new(db.clone())),
            data_protector.clone(),
        )
        .with_events(Arc::clone(&events)),
        client_management: ClientManagementService::new(
            Arc::new(ClientManagementRepositoryImpl::new(db.clone())),
            data_protector.clone(),
            Arc::new(ClientPublicKeyReaderImpl),
        )
        .with_remote_fetcher(Arc::clone(&remote_fetcher))
        .with_provider(Arc::clone(&oidc_provider))
        .with_cors_origins_refresher(settings.cors_origins())
        .with_events(Arc::clone(&events)),
        oidc: (*oidc_provider).clone(),
        oidc_authorize: oidc_authorize.clone(),
        pushed_authorization: PushedAuthorizationService::new(
            Arc::clone(&client_authenticator),
            oidc_authorize,
            client_authorization_repo.clone(),
            Arc::clone(&oidc_provider),
        ),
        oidc_token: TokenService::new(TokenServiceDependencies {
            client_authorization_repo: client_authorization_repo.clone(),
            device_repo: device_repo.clone(),
            key_repo: key_repo.clone(),
            key_jwk_repo: key_jwk_repo.clone(),
            user_repo: user_repo.clone(),
            client_repo: oidc_client_repo.clone(),
            credential_repo: oidc_credential_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
            signing_algorithm_detector: signing_algorithm_detector.clone(),
            data_protector: data_protector.clone(),
            session_repo: session_repo.clone(),
            management_authority_repo: authorization.clone(),
            rbac_authorization_repo: rbac_authorization_repo.clone(),
        })
        .with_remote_fetcher(Arc::clone(&remote_fetcher))
        .with_runtime_key_ring(settings.key_ring())
        .with_events(Arc::clone(&events)),
        oidc_logout: LogoutService::new(LogoutServiceDependencies {
            client_repo: oidc_client_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
            key_repo: key_repo.clone(),
            key_jwk_repo: key_jwk_repo.clone(),
            signing_algorithm_detector: signing_algorithm_detector.clone(),
            backchannel_sender,
            session_repo: session_repo.clone(),
        })
        .with_runtime_key_ring(settings.key_ring())
        .with_events(Arc::clone(&events)),
        user_info: UserInfoService::new(UserInfoServiceDependencies {
            user_repo: user_repo.clone(),
            client_repo: oidc_client_repo.clone(),
            credential_repo: oidc_credential_repo.clone(),
            client_authorization_repo: client_authorization_repo.clone(),
            key_service,
            provider_service: Arc::clone(&oidc_provider),
            device_repo: device_repo.clone(),
            session_repo: session_repo.clone(),
            management_authority_repo: authorization.clone(),
            rbac_authorization_repo: rbac_authorization_repo.clone(),
        }),
        dynamic_client_registration: DynamicClientRegistrationService::new(
            settings.setting::<OpenIdConnectSettings>(),
            oidc_client_registration_repo.clone(),
            oidc_credential_repo.clone(),
            scope_catalog.clone(),
        )
        .with_remote_fetcher(Arc::clone(&remote_fetcher))
        .with_default_skip_consent(conformance_mode_active())
        .with_cors_origins_refresher(settings.cors_origins())
        .with_events(Arc::clone(&events)),
        device_authorization: DeviceAuthorizationService::new(
            DeviceAuthorizationServiceDependencies {
                client_authentication: client_authenticator,
                client_repo: oidc_client_repo.clone(),
                device_repo: device_repo.clone(),
                provider_service: Arc::clone(&oidc_provider),
                app: settings.setting(),
                oidc: settings.setting(),
            },
        )
        .with_events(Arc::clone(&events)),
        login_runtime: LoginRuntimeService::new(
            Arc::new(LoginRuntimeRepositoryImpl::new(db.clone())),
            settings.setting::<AppSettings>(),
        ),
        console_runtime: ConsoleRuntimeService::new(
            settings.setting::<AppSettings>(),
            settings.setting::<InstallationSettings>(),
        ),
        client_key_coverage: ClientKeyCoverageService::new(oidc_credential_repo.clone()),
        workload_authenticator,
        data_protector,
        app_settings: settings.setting(),
        session_settings: settings.setting(),
        email_sender,
        email_queue,
        events,
    })
}
