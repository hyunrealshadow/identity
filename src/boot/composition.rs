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
        settings::{AuthenticationSettingsService, PasswordSettings},
    },
    authorization::ManagementAccessService,
    client::ClientManagementService,
    console::ConsoleRuntimeService,
    data_protection::DataProtectorImpl,
    email::{
        management::{EmailManagementDependencies, EmailSettingsService},
        settings::EmailPolicySettings,
    },
    install::{InstallService, settings::InstallationSettings},
    instance_overview::InstanceOverviewService,
    key::{
        asymmetric::AsymmetricKeyService,
        management::{KeyManagementDependencies, KeyManagementService},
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
        settings::{OpenIdConnectSettings, ProtocolSettingsService},
        token::{TokenService, TokenServiceDependencies},
        user_info::{UserInfoService, UserInfoServiceDependencies},
    },
    pseudonym::{PseudonymService, PseudonymServiceDependencies},
    rbac::{GroupManagementService, RbacManagementService},
    setting::{AppSettings, SettingsEditor, management::InstanceSettingService},
    user::{
        invitation::{InvitationDelivery, InvitationService},
        management::{UserInvitations, UserManagementService},
        security_notification::SecurityNotifier,
    },
};
use identity_domain::client::BUILTIN_CLIENT_SECRET_LIFETIME;
use identity_domain::protocol::WorkloadAuthenticator;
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
            audit::PgAuditQueryRepository,
            authentication::{PgChallengeRepository, PgLoginRepository, PgSessionRepository},
            authorization::{
                PgAuthorityQueryRepository, PgGroupRepository, PgResourceRepository,
                PgRoleRepository,
            },
            client::{PgClientCredentialRepository, PgClientRepository},
            key::PgKeyRepository,
            oauth_grant::{PgGrantArtifactRepository, PgUserConsentRepository},
            overview::PgInstanceOverviewRepository,
            pseudonym::PgPseudonymRepository,
            setting::{PgInstallRepository, PgInstanceSettingRepository},
            user::{PgUserCredentialRepository, PgUserRepository},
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
    let key_repo = Arc::new(PgKeyRepository::new(db.clone()));
    let signing_algorithm_detector = Arc::new(SigningAlgorithmDetectorImpl);
    let key_jwk_generator = Arc::new(KeyJwkGeneratorImpl);
    let secret_sealer = settings.secret_sealer();
    let data_protector = Arc::new(DataProtectorImpl::new(
        settings.key_ring(),
        Arc::new(XChaCha20DataProtectionCipher),
    ));
    let resource_repo = Arc::new(PgResourceRepository::new(db.clone()));
    let role_repo = Arc::new(PgRoleRepository::new(db.clone()));
    let group_repo = Arc::new(PgGroupRepository::new(db.clone()));
    let authority_query = Arc::new(PgAuthorityQueryRepository::new(db.clone()));
    let client_repo = Arc::new(PgClientRepository::new(db.clone()));
    let client_credential_repo = Arc::new(PgClientCredentialRepository::new(db.clone()));
    let email_queue = identity_infrastructure::email::EmailQueue::new(data_protector.clone());
    let user_credential_repo = Arc::new(PgUserCredentialRepository::new(db.clone()));
    let user_repo =
        Arc::new(PgUserRepository::new(db.clone()).with_email_queue(email_queue.clone()));
    let session_repo = Arc::new(PgSessionRepository::new(db.clone()));
    let login_repo = Arc::new(PgLoginRepository::new(db.clone()));
    let totp = Arc::new(TotpVerifierImpl);
    let password_hasher = Arc::new(PasswordHasherImpl::new());
    let key_generator = Arc::new(AsymmetricKeyGeneratorImpl);
    let rotation_material = Arc::new(KeyRotationMaterialGeneratorImpl::new(settings.setting()));
    let email_sender: Arc<dyn identity_application::email::EmailSender> =
        Arc::new(identity_infrastructure::email::SmtpEmailSender::new()?);
    let email_renderer: Arc<dyn identity_application::email::EmailTemplateRenderer> =
        Arc::new(identity_infrastructure::email::TeraEmailTemplateRenderer);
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
    let breach_checker = Arc::new(PwnedPasswordChecker::new()?);
    // Challenges sent by email are queued with it.
    let challenge_repo =
        Arc::new(PgChallengeRepository::new(db.clone()).with_email_queue(email_queue.clone()));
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
            settings.secret_sealer(),
        )
        .with_events(Arc::clone(&events))
        .with_notifier(Arc::clone(&security_notifier)),
    );

    let grant_artifact_repo = Arc::new(PgGrantArtifactRepository::new(db.clone()));
    let user_consent_repo = Arc::new(PgUserConsentRepository::new(db.clone()));
    let oidc_provider = Arc::new(
        OpenIdProviderService::new(
            OpenIdProviderSettings {
                app: settings.setting(),
                installation: settings.setting(),
                oidc: settings.setting(),
                session: settings.setting(),
            },
            OpenIdProviderPorts {
                authority: authority_query.clone(),
            },
        )
        .with_key_repo(key_repo.clone())
        .with_signing_algorithm_detector(signing_algorithm_detector.clone()),
    );
    let oidc_authorize = AuthorizeService::new(AuthorizeServiceDependencies {
        client_repo: client_repo.clone(),
        credential_repo: client_credential_repo.clone(),
        grant_artifact_repo: grant_artifact_repo.clone(),
        user_consent_repo: user_consent_repo.clone(),
        login_repo: login_repo.clone(),
        user_repo: user_repo.clone(),
        key_repo: key_repo.clone(),
        provider_service: Arc::clone(&oidc_provider),
        data_protector: data_protector.clone(),
        remote_fetcher: Arc::clone(&remote_fetcher),
        authority_repo: authority_query.clone(),
        session_repo: session_repo.clone(),
    })
    .with_runtime_key_ring(settings.key_ring())
    .with_events(Arc::clone(&events));
    let client_authenticator = Arc::new(
        ClientAuthenticator::new(ClientAuthenticatorDependencies {
            client_repo: client_repo.clone(),
            credential_repo: client_credential_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
            sealer: Arc::clone(&secret_sealer),
        })
        .with_remote_fetcher(Arc::clone(&remote_fetcher)),
    );
    let key_service = Arc::new(
        AsymmetricKeyService::new(
            key_repo.clone(),
            key_generator.clone(),
            key_jwk_generator.clone(),
        )
        .with_runtime_key_ring(settings.key_ring()),
    );
    let settings_editor = SettingsEditor::new(
        Arc::new(PgInstanceSettingRepository::new(
            db.clone(),
            settings.registry(),
        )),
        settings.store(),
    )
    .with_events(Arc::clone(&events));
    Ok(AppServices {
        management_access: ManagementAccessService::new(authority_query.clone())
            .with_session_settings(settings.setting()),
        passkey: passkey.clone(),
        login: LoginService::new(
            user_repo.clone(),
            user_credential_repo.clone(),
            session_repo.clone(),
            login_repo.clone(),
            password_hasher.clone(),
            totp.clone(),
            settings.secret_sealer(),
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
            challenges: challenge_repo.clone(),
            renderer: Arc::clone(&email_renderer),
            protector: data_protector.clone(),
        })
        .with_registration()
        .with_notifier(Arc::clone(&security_notifier))
        .with_events(Arc::clone(&events)),
        session: SessionService::new(session_repo.clone())
            .with_data_protector(data_protector.clone())
            .with_events(Arc::clone(&events)),
        account: AccountService::new(user_repo.clone())
            .with_email_verification(EmailVerificationDependencies {
                repository: challenge_repo.clone(),
                renderer: Arc::clone(&email_renderer),
                app: settings.setting(),
                email: settings.email_settings(),
            })
            .with_events(Arc::clone(&events)),
        mfa,
        key: key_service.clone(),
        key_rotation: KeyRotationService::new(
            key_repo.clone(),
            rotation_material.clone(),
            Arc::clone(&secret_sealer),
            settings.key_ring(),
        ),
        pseudonym: PseudonymService::new(PseudonymServiceDependencies {
            repository: Arc::new(PgPseudonymRepository::new(db.clone())),
            runtime_key_ring: settings.key_ring(),
        }),
        key_management: KeyManagementService::new(KeyManagementDependencies {
            repository: key_repo.clone(),
            generator: rotation_material.clone(),
            key_generator: key_generator.clone(),
            jwk_generator: key_jwk_generator.clone(),
            certificate_generator: Arc::new(CertificateGeneratorImpl),
            app: settings.setting(),
            runtime_key_ring: settings.key_ring(),
            data_protector: data_protector.clone(),
            sealer: Arc::clone(&secret_sealer),
        })
        .with_settings_refresher(settings.store())
        .with_events(Arc::clone(&events)),
        instance_setting: InstanceSettingService::new(settings_editor.clone()),
        protocol_settings: ProtocolSettingsService::new(settings_editor.clone()),
        authentication_settings: AuthenticationSettingsService::new(settings_editor.clone()),
        email_settings: EmailSettingsService::new(
            settings_editor,
            EmailManagementDependencies {
                renderer: Arc::clone(&email_renderer),
                sender: Arc::clone(&email_sender),
                delivery: settings.email_delivery(),
                sealer: settings.secret_sealer(),
            },
        ),
        install: InstallService {
            breach_checker: breach_checker.clone(),
            password_hasher: password_hasher.clone(),
            installation: settings.setting(),
            password: settings.setting(),
            settings_refresher: settings.store(),
            key_generator: key_generator.clone(),
            certificate_generator: Arc::new(CertificateGeneratorImpl),
            jwk_generator: key_jwk_generator.clone(),
            sealer: Arc::clone(&secret_sealer),
            repository: Arc::new(
                PgInstallRepository::new(db.clone())
                    .with_console_client_config(console_installation),
            ),
            runtime_key_ring: settings.key_ring(),
            cors_origins: Some(settings.cors_origins()),
            client_secret_lifetime: BUILTIN_CLIENT_SECRET_LIFETIME,
        },
        audit_query: AuditQueryService::new(
            Arc::new(PgAuditQueryRepository::new(db.clone())),
            data_protector.clone(),
        ),
        instance_overview: InstanceOverviewService::new(Arc::new(
            PgInstanceOverviewRepository::new(db.clone()),
        )),
        user_management: UserManagementService::new(
            user_repo.clone(),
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
            repository: challenge_repo.clone(),
        })
        .with_notifier(Arc::clone(&security_notifier))
        .with_events(Arc::clone(&events)),
        invitation: InvitationService::new(
            challenge_repo.clone(),
            password_hasher.clone(),
            breach_checker.clone(),
            settings.setting::<PasswordSettings>(),
        )
        .with_events(Arc::clone(&events)),
        rbac_management: RbacManagementService::new(
            resource_repo,
            role_repo,
            authority_query.clone(),
            data_protector.clone(),
        )
        .with_events(Arc::clone(&events)),
        group_management: GroupManagementService::new(group_repo, data_protector.clone())
            .with_events(Arc::clone(&events)),
        client_management: ClientManagementService::new(
            client_repo.clone(),
            client_credential_repo.clone(),
            data_protector.clone(),
            Arc::new(ClientPublicKeyReaderImpl),
            Arc::clone(&secret_sealer),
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
            grant_artifact_repo.clone(),
            Arc::clone(&oidc_provider),
        ),
        oidc_token: TokenService::new(TokenServiceDependencies {
            grant_artifact_repo: grant_artifact_repo.clone(),
            key_repo: key_repo.clone(),
            user_repo: user_repo.clone(),
            client_repo: client_repo.clone(),
            credential_repo: client_credential_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
            data_protector: data_protector.clone(),
            session_repo: session_repo.clone(),
            authority_repo: authority_query.clone(),
            sealer: Arc::clone(&secret_sealer),
        })
        .with_remote_fetcher(Arc::clone(&remote_fetcher))
        .with_runtime_key_ring(settings.key_ring())
        .with_events(Arc::clone(&events)),
        oidc_logout: LogoutService::new(LogoutServiceDependencies {
            client_repo: client_repo.clone(),
            provider_service: Arc::clone(&oidc_provider),
            key_repo: key_repo.clone(),
            backchannel_sender,
            session_repo: session_repo.clone(),
        })
        .with_runtime_key_ring(settings.key_ring())
        .with_events(Arc::clone(&events)),
        user_info: UserInfoService::new(UserInfoServiceDependencies {
            user_repo: user_repo.clone(),
            client_repo: client_repo.clone(),
            credential_repo: client_credential_repo.clone(),
            grant_artifact_repo: grant_artifact_repo.clone(),
            key_service,
            provider_service: Arc::clone(&oidc_provider),
            session_repo: session_repo.clone(),
            authority_repo: authority_query.clone(),
            data_protector: data_protector.clone(),
        }),
        dynamic_client_registration: DynamicClientRegistrationService::new(
            settings.setting::<OpenIdConnectSettings>(),
            client_repo.clone(),
            client_credential_repo.clone(),
            authority_query,
            Arc::clone(&secret_sealer),
        )
        .with_remote_fetcher(Arc::clone(&remote_fetcher))
        .with_default_skip_consent(conformance_mode_active())
        .with_cors_origins_refresher(settings.cors_origins())
        .with_events(Arc::clone(&events)),
        device_authorization: DeviceAuthorizationService::new(
            DeviceAuthorizationServiceDependencies {
                client_authentication: client_authenticator,
                client_repo: client_repo.clone(),
                grant_artifact_repo: grant_artifact_repo.clone(),
                provider_service: Arc::clone(&oidc_provider),
                app: settings.setting(),
                oidc: settings.setting(),
            },
        )
        .with_events(Arc::clone(&events)),
        login_runtime: LoginRuntimeService::new(
            client_repo.clone(),
            settings.setting::<AppSettings>(),
            Arc::clone(&secret_sealer),
        ),
        console_runtime: ConsoleRuntimeService::new(
            settings.setting::<AppSettings>(),
            settings.setting::<InstallationSettings>(),
        ),
        client_key_coverage: ClientKeyCoverageService::new(client_credential_repo.clone()),
        workload_authenticator,
        secret_maintenance: Arc::new(identity_application::secret::SecretMaintenance::new(
            Arc::new(
                identity_infrastructure::database::repository::secret::PgSecretRepository::new(
                    db.clone(),
                ),
            ),
            Arc::clone(&secret_sealer),
        )),
        secret_sealer,
        data_protector,
        app_settings: settings.setting(),
        session_settings: settings.setting(),
        email_sender,
        email_queue,
        events,
    })
}
