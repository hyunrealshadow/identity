//! Instance settings and key management writes against PostgreSQL: live
//! authority recheck, human-only scopes, optimistic locking, key lifecycle
//! invariants and the semantic audit written with each change.

use std::{collections::HashSet, future::Future, pin::Pin, sync::Arc};

use identity_application::{
    authentication::settings::{AuthenticationSettingsGroup, SignInSettings},
    authorization::ManagementAuthority,
    email::{
        EmailDeliveryError, EmailMessage, EmailSender,
        management::{
            EmailAuthenticationInput, EmailDeliveryGroup, EmailManagementDependencies,
            EmailSettingsService, EmailSettingsView, SendTestEmailCommand,
            UpdateEmailDeliveryCommand,
        },
        settings::{
            EmailDeliverySettings, SMTP_AUTHENTICATION_KEY, SmtpAuthentication, SmtpSecurity,
            Xoauth2Grant,
        },
    },
    error::AppError,
    key::{
        asymmetric::{AsymmetricKeyService, GeneratedKeyJwk, KeyJwkGenerator},
        management::{
            CreateKeyTransaction, CreateRequestEncryptionKeyCommand, CreateSigningKeyCommand,
            KeyLifecycleCommand, KeyManagementDependencies, KeyManagementService, ManagedKeyFilter,
            ManagedKeyQuery, ManagedKeyStatus, ManagedKeyUse, RevokeKeyTransaction,
            RotateKeyTransaction,
        },
        rotation::successor_material,
        runtime::{RuntimeKeyRing, RuntimeKeyRingProvider},
    },
    openid_connect::settings::{OpenIdConnectSettings, ProtocolSettingsGroup},
    secret::SecretSealer,
    setting::{
        AppSettings, InstanceSettingRepository, InstanceSettingRepositoryError, Setting,
        SettingChanges, SettingGroup, SettingsEditor, SettingsSnapshot,
        UpdateInstanceSettingsTransaction, management::InstanceSettingsView,
    },
};
use identity_domain::{
    audit::AuditAction,
    authorization::ManagementScope,
    key::{
        AsymmetricKeyAlgorithm, DataProtectionKeyRing, JwaSigningAlgorithm, KeyData, KeyOid,
        PublicJwk, SymmetricKeyAlgorithm, SymmetricKeyData,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
        repository::{KeyRepository, KeyRepositoryError, SetDefaultSigningAlgorithmTransaction},
    },
    secret::SecretRef,
};
use identity_infrastructure::{
    crypto::{
        certificate_generator::CertificateGeneratorImpl, key::AsymmetricKeyGeneratorImpl,
        key_jwk::KeyJwkGeneratorImpl, key_rotation::KeyRotationMaterialGeneratorImpl,
    },
    database::{
        repository::{
            key::PgKeyRepository,
            setting::{PgInstanceSettingRepository, read_section},
        },
        seed,
    },
    email::{CachedEmailDelivery, TeraEmailTemplateRenderer},
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use super::{
    client_management::{administrator, machine, owner},
    common::{PlainProtector, isolated},
};

async fn audit_count(db: &DatabaseConnection, action: AuditAction, target: Uuid) -> i64 {
    db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT count(*)::bigint AS value FROM audit WHERE action=$1 AND target_oid=$2",
        [action.to_string().into(), target.into()],
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get("", "value")
    .unwrap()
}

fn enable_registration(
    authority: &ManagementAuthority,
    expected_version: Uuid,
) -> UpdateInstanceSettingsTransaction {
    UpdateInstanceSettingsTransaction::for_group(
        authority.clone(),
        ProtocolSettingsGroup,
        expected_version,
        |current: &SettingsSnapshot| {
            let mut next = current.section::<OpenIdConnectSettings>();
            next.dynamic_registration.enabled = true;
            Ok(SettingChanges::default().set_section(&next)?)
        },
    )
}

async fn load_state(repo: &PgInstanceSettingRepository) -> SettingsSnapshot {
    repo.load_snapshot().await.unwrap()
}

/// Every setting management reads.
fn views(snapshot: &SettingsSnapshot) -> (InstanceSettingsView, EmailSettingsView) {
    (snapshot.into(), snapshot.into())
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_instance_settings_are_versioned_audited_and_human_only() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = ProtocolSettingsGroup;
        let before = load_state(&repo).await;
        assert!(!before.section::<OpenIdConnectSettings>().dynamic_registration.enabled);
        let version = group.version(&before);

        // Settings writes are human-only: a machine principal holding the
        // scope row is rejected and nothing changes.
        let robot = machine(&db, &[ManagementScope::ProtocolSettingsWrite]).await;
        let denied = repo.update(enable_registration(&robot, version)).await.unwrap_err();
        assert!(matches!(denied, InstanceSettingRepositoryError::Authorization(_)), "{denied:?}");
        assert_eq!(group.version(&load_state(&repo).await), version);

        // Each group has its own write scope; holding another one is not enough.
        let other = administrator(
            &db,
            &[
                ManagementScope::SettingsRead,
                ManagementScope::AuthenticationSettingsWrite,
                ManagementScope::SessionSettingsWrite,
                ManagementScope::EmailSettingsWrite,
                ManagementScope::EmailTemplatesWrite,
            ],
        )
        .await;
        let denied = repo.update(enable_registration(&other, version)).await.unwrap_err();
        assert!(matches!(denied, InstanceSettingRepositoryError::Authorization(_)), "{denied:?}");
        assert_eq!(group.version(&load_state(&repo).await), version);

        let owner = administrator(&db, &[ManagementScope::ProtocolSettingsWrite]).await;
        let after = repo.update(enable_registration(&owner, version)).await.unwrap();
        assert!(after.section::<OpenIdConnectSettings>().dynamic_registration.enabled);
        let next = group.version(&after);
        assert_ne!(next, version);
        // Untouched groups keep their version.
        assert_eq!(
            AuthenticationSettingsGroup.version(&after),
            AuthenticationSettingsGroup.version(&before)
        );
        assert_eq!(views(&load_state(&repo).await), views(&after));
        assert_eq!(audit_count(&db, AuditAction::SettingProtocolUpdate, group.audit_target_oid()).await, 1);

        // A stale editor loses: no write and no audit record.
        let stale = repo.update(enable_registration(&owner, version)).await.unwrap_err();
        assert!(matches!(
            stale,
            InstanceSettingRepositoryError::VersionConflict { current_version } if current_version == next
        ));
        assert_eq!(audit_count(&db, AuditAction::SettingProtocolUpdate, group.audit_target_oid()).await, 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_identifier_enumeration_setting_is_versioned_and_audited() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = AuthenticationSettingsGroup;
        let before = load_state(&repo).await;
        assert!(
            before
                .section::<SignInSettings>()
                .identifier_enumeration_allowed
        );

        let owner = administrator(&db, &[ManagementScope::AuthenticationSettingsWrite]).await;
        let after = repo
            .update(UpdateInstanceSettingsTransaction::for_group(
                owner,
                group,
                group.version(&before),
                |_: &SettingsSnapshot| {
                    Ok(SettingChanges::default().set_section_field(
                        &SignInSettings {
                            identifier_enumeration_allowed: false,
                            ..SignInSettings::default()
                        },
                        "identifier_enumeration_allowed",
                    )?)
                },
            ))
            .await
            .unwrap();
        assert!(
            !after
                .section::<SignInSettings>()
                .identifier_enumeration_allowed
        );
        assert_eq!(views(&load_state(&repo).await), views(&after));
        assert_ne!(group.version(&after), group.version(&before));
        assert_eq!(
            ProtocolSettingsGroup.version(&after),
            ProtocolSettingsGroup.version(&before)
        );

        let changes: serde_json::Value = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT changes FROM audit WHERE action=$1 AND target_oid=$2",
                [
                    AuditAction::SettingAuthenticationUpdate.to_string().into(),
                    group.audit_target_oid().into(),
                ],
            ))
            .await
            .unwrap()
            .expect("authentication settings audit")
            .try_get("", "changes")
            .unwrap();
        let text = changes.to_string();
        assert!(text.contains("identifier_enumeration_allowed"), "{text}");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_email_delivery_is_versioned_and_audited_without_secrets() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = EmailDeliveryGroup;
        let before = load_state(&repo).await;
        assert!(!before.section::<EmailDeliverySettings>().is_configured());

        let owner = administrator(&db, &[ManagementScope::EmailSettingsWrite]).await;
        let reference = SecretRef::generate();
        let after = repo
            .update(UpdateInstanceSettingsTransaction::for_group(
                owner.clone(),
                group,
                group.version(&before),
                move |_: &SettingsSnapshot| {
                    Ok(
                        SettingChanges::default().set_section(&EmailDeliverySettings {
                            enabled: true,
                            host: "smtp.example.test".to_owned(),
                            sender_address: "identity@example.test".to_owned(),
                            authentication: SmtpAuthentication::Password {
                                username: "mailer".to_owned(),
                                password: reference.into(),
                            },
                            ..EmailDeliverySettings::default()
                        })?,
                    )
                },
            ))
            .await
            .unwrap();
        assert!(after.section::<EmailDeliverySettings>().is_configured());
        assert_eq!(views(&load_state(&repo).await), views(&after));
        assert_ne!(group.version(&after), group.version(&before));
        assert_eq!(
            AuthenticationSettingsGroup.version(&after),
            AuthenticationSettingsGroup.version(&before)
        );
        assert_eq!(
            ProtocolSettingsGroup.version(&after),
            ProtocolSettingsGroup.version(&before)
        );

        let changes: serde_json::Value = db
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT changes FROM audit WHERE action=$1 AND target_oid=$2",
                [
                    AuditAction::SettingEmailUpdate.to_string().into(),
                    group.audit_target_oid().into(),
                ],
            ))
            .await
            .unwrap()
            .expect("email settings audit")
            .try_get("", "changes")
            .unwrap();
        let text = changes.to_string();
        assert!(text.contains("smtp.example.test"), "{text}");
        assert!(!text.contains(&reference.as_uuid().to_string()), "{text}");

        // A stale editor loses without writing or auditing.
        let stale = repo
            .update(UpdateInstanceSettingsTransaction::for_group(
                owner,
                group,
                group.version(&before),
                |current: &SettingsSnapshot| {
                    let mut next = current.section::<EmailDeliverySettings>();
                    next.enabled = false;
                    Ok(SettingChanges::default().set_section(&next)?)
                },
            ))
            .await
            .unwrap_err();
        assert!(matches!(
            stale,
            InstanceSettingRepositoryError::VersionConflict { .. }
        ));
        assert!(
            load_state(&repo)
                .await
                .section::<EmailDeliverySettings>()
                .enabled
        );
        assert_eq!(
            audit_count(
                &db,
                AuditAction::SettingEmailUpdate,
                group.audit_target_oid()
            )
            .await,
            1
        );
    })
    .await;
}

/// Keeps the settings each message would be sent with.
#[derive(Default)]
struct RecordingSender(std::sync::Mutex<Vec<EmailDeliverySettings<String>>>);

#[async_trait::async_trait]
impl EmailSender for RecordingSender {
    async fn send(
        &self,
        settings: &EmailDeliverySettings<String>,
        _message: EmailMessage,
    ) -> Result<(), EmailDeliveryError> {
        self.0.lock().unwrap().push(settings.clone());
        Ok(())
    }
}

/// The SMTP secrets stored, as `(purpose, reference)` in reference order,
/// each checked to be owned by the authentication row.
async fn smtp_secrets(db: &DatabaseConnection) -> Vec<(String, Uuid)> {
    use identity_infrastructure::database::entity::{secret, setting};
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

    let row = setting::Entity::find()
        .filter(setting::Column::Key.eq(SMTP_AUTHENTICATION_KEY))
        .one(db)
        .await
        .unwrap()
        .expect("authentication row");
    secret::Entity::find()
        .filter(secret::Column::OwnerKind.eq("setting"))
        .order_by_asc(secret::Column::Oid)
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|secret| {
            assert_eq!(secret.owner_oid, row.oid);
            (secret.purpose, secret.oid)
        })
        .collect()
}

async fn stored_authentication(db: &DatabaseConnection) -> serde_json::Value {
    db.query_one_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT value FROM setting WHERE key=$1",
        [SMTP_AUTHENTICATION_KEY.into()],
    ))
    .await
    .unwrap()
    .expect("authentication row")
    .try_get("", "value")
    .unwrap()
}

fn delivery_command(
    expected_version: Uuid,
    authentication: EmailAuthenticationInput,
) -> UpdateEmailDeliveryCommand {
    UpdateEmailDeliveryCommand {
        enabled: true,
        host: "smtp.example.test".to_owned(),
        port: 587,
        security: SmtpSecurity::StartTls,
        sender_address: "identity@example.test".to_owned(),
        sender_name: None,
        authentication,
        expected_version,
        client_mutation_id: None,
    }
}

fn password(password: Option<&str>) -> EmailAuthenticationInput {
    EmailAuthenticationInput::Password {
        username: "mailer".to_owned(),
        password: password.map(str::to_owned),
    }
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_smtp_secrets_are_sealed_for_their_row_and_replaced_with_it() {
    isolated(|db| async move {
        let sealer = sealer();
        seed::run_all(&db, &sealer).await.unwrap();
        owner(&db).await;
        let authority = administrator(&db, &[ManagementScope::EmailSettingsWrite]).await;
        let delivery = Arc::new(
            CachedEmailDelivery::new(db.clone(), Arc::clone(&sealer))
                .await
                .unwrap(),
        );
        let sender = Arc::new(RecordingSender::default());
        let service = EmailSettingsService::new(
            SettingsEditor::new(
                Arc::new(PgInstanceSettingRepository::with_application_registry(
                    db.clone(),
                )),
                delivery.clone(),
            ),
            EmailManagementDependencies {
                renderer: Arc::new(TeraEmailTemplateRenderer),
                sender: sender.clone(),
                delivery: delivery.clone(),
                sealer: Arc::clone(&sealer),
            },
        );
        let version = |view: &EmailSettingsView| view.delivery.version;
        let send_test = || {
            service.send_test(SendTestEmailCommand {
                recipient: "operator@example.test".to_owned(),
                locale: "en".to_owned(),
                template: None,
            })
        };
        let sent_password = |index: usize| match &sender.0.lock().unwrap()[index].authentication {
            SmtpAuthentication::Password { password, .. } => password.clone(),
            other => panic!("expected a password, got {other:?}"),
        };

        let view = service.read().await.unwrap();
        let view = service
            .update_delivery(
                &authority,
                delivery_command(version(&view), password(Some("first-smtp-password"))),
            )
            .await
            .unwrap();
        let [(ref purpose, first)] = smtp_secrets(&db).await[..] else {
            panic!("expected one stored secret");
        };
        let purpose = purpose.clone();
        assert_eq!(purpose, "smtp_password");
        let stored = stored_authentication(&db).await;
        assert_eq!(
            stored["password"],
            serde_json::json!({ "secret_ref": first })
        );
        assert!(!stored.to_string().contains("first-smtp-password"));
        assert!(view.delivery.authentication.password_set);
        send_test().await.unwrap();
        assert_eq!(sent_password(0), "first-smtp-password");

        // Left out, the stored password is kept as it is.
        let view = service
            .update_delivery(&authority, delivery_command(version(&view), password(None)))
            .await
            .unwrap();
        assert_eq!(smtp_secrets(&db).await, vec![(purpose.clone(), first)]);

        // Entered again, even unchanged, it is stored anew and the old one
        // deleted with the change.
        let view = service
            .update_delivery(
                &authority,
                delivery_command(version(&view), password(Some("second-smtp-password"))),
            )
            .await
            .unwrap();
        let [(_, second)] = smtp_secrets(&db).await.as_slice()[..] else {
            panic!("expected one stored secret");
        };
        assert_ne!(second, first);
        send_test().await.unwrap();
        assert_eq!(sent_password(1), "second-smtp-password");

        // Another method drops every secret of the one it replaces.
        let view = service
            .update_delivery(
                &authority,
                delivery_command(
                    version(&view),
                    EmailAuthenticationInput::Xoauth2 {
                        username: "mailer@example.test".to_owned(),
                        token_endpoint: "https://login.example.test/token".to_owned(),
                        client_id: "mailer".to_owned(),
                        client_secret: Some("oauth-client-secret".to_owned()),
                        grant: Xoauth2Grant::RefreshToken,
                        refresh_token: Some("oauth-refresh-token".to_owned()),
                        scope: None,
                    },
                ),
            )
            .await
            .unwrap();
        let purposes = smtp_secrets(&db)
            .await
            .into_iter()
            .map(|(purpose, _)| purpose)
            .collect::<HashSet<_>>();
        assert_eq!(
            purposes,
            HashSet::from([
                "smtp_oauth_client_secret".to_owned(),
                "smtp_oauth_refresh_token".to_owned()
            ])
        );
        assert_eq!(
            identity_domain::secret::SecretRepository::count_unowned(
                &identity_infrastructure::database::repository::secret::PgSecretRepository::new(
                    db.clone()
                )
            )
            .await
            .unwrap(),
            0
        );
        service
            .update_delivery(
                &authority,
                delivery_command(version(&view), EmailAuthenticationInput::None),
            )
            .await
            .unwrap();
        assert!(smtp_secrets(&db).await.is_empty());

        let audits: Vec<Option<serde_json::Value>> = db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT changes FROM audit WHERE action=$1",
                [AuditAction::SettingEmailUpdate.to_string().into()],
            ))
            .await
            .unwrap()
            .into_iter()
            .map(|row| row.try_get("", "changes").unwrap())
            .collect();
        assert_eq!(audits.len(), 5);
        let audited = serde_json::to_string(&audits).unwrap();
        for secret in [
            "first-smtp-password",
            "second-smtp-password",
            "oauth-client-secret",
            "oauth-refresh-token",
        ] {
            assert!(!audited.contains(secret), "{audited}");
        }
        assert!(!audited.contains(&first.to_string()), "{audited}");
    })
    .await;
}

/// Seals secrets for the keys these tests store. The repository never opens
/// them, so a key that lives only in this process is enough.
fn sealer() -> Arc<SecretSealer> {
    identity_infrastructure::secret::ephemeral_secret_sealer().unwrap()
}

/// Stores `data` as a new key, sealed.
async fn stored_key(db: &DatabaseConnection, data: KeyData) -> KeyOid {
    let oid = KeyOid::generate();
    PgKeyRepository::new(db.clone())
        .create(
            oid,
            &sealer().seal_record(oid.as_uuid(), data).unwrap(),
            Some(Timestamp::now() + SignedDuration::from_hours(24 * 90)),
        )
        .await
        .unwrap()
        .descriptor
        .oid
}

async fn symmetric_key(db: &DatabaseConnection) -> KeyOid {
    stored_key(
        db,
        KeyData::Symmetric(SymmetricKeyData {
            key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        }),
    )
    .await
}

/// A managed key created from `data` and the `jwks` it publishes.
fn create_transaction(
    authority: &ManagementAuthority,
    data: KeyData,
    jwks: Vec<GeneratedKeyJwk>,
) -> CreateKeyTransaction {
    let oid = KeyOid::generate();
    CreateKeyTransaction {
        authority: authority.clone(),
        oid,
        data: sealer().seal_record(oid.as_uuid(), data).unwrap(),
        jwks,
        set_as_default: None,
        now: Timestamp::now(),
    }
}

async fn rotate(
    db: &DatabaseConnection,
    authority: &ManagementAuthority,
    oid: KeyOid,
) -> Result<identity_application::key::management::KeyRotationResult, KeyRepositoryError> {
    let repo = PgKeyRepository::new(db.clone());
    let key = repo.find_by_oid(oid).await.unwrap().unwrap();
    let now = Timestamp::now();
    let material = successor_material(
        &KeyRotationMaterialGeneratorImpl::default(),
        &sealer(),
        &key,
        now,
    )
    .unwrap();
    repo.rotate(RotateKeyTransaction {
        authority: authority.clone(),
        key_oid: oid,
        material,
        revoke_previous: false,
        now,
    })
    .await
}

struct EmptyKeyRing;

impl RuntimeKeyRingProvider for EmptyKeyRing {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        Arc::new(RuntimeKeyRing::new(
            DataProtectionKeyRing::new(vec![]),
            None,
        ))
    }

    fn refresh_value<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }
}

fn key_management(repo: Arc<PgKeyRepository>) -> KeyManagementService {
    let app = Setting::fixed(AppSettings {
        domain: Some("identity.example.com".to_owned()),
        ..AppSettings::default()
    });
    KeyManagementService::new(KeyManagementDependencies {
        repository: repo,
        generator: Arc::new(KeyRotationMaterialGeneratorImpl::new(app.clone())),
        key_generator: Arc::new(AsymmetricKeyGeneratorImpl),
        jwk_generator: Arc::new(KeyJwkGeneratorImpl),
        certificate_generator: Arc::new(CertificateGeneratorImpl),
        app,
        runtime_key_ring: Arc::new(EmptyKeyRing),
        data_protector: Arc::new(PlainProtector),
        sealer: sealer(),
    })
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_added_signing_keys_publish_their_certificate() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let creator = administrator(&db, &[ManagementScope::KeysWrite]).await;
        let repo = Arc::new(PgKeyRepository::new(db.clone()));
        let service = key_management(repo.clone());
        for algorithm in [
            JwaSigningAlgorithm::MlDsa65,
            JwaSigningAlgorithm::Es256,
            JwaSigningAlgorithm::Ps256,
        ] {
            let added = service
                .create_signing_key(
                    &creator,
                    CreateSigningKeyCommand {
                        algorithm,
                        key_algorithm: None,
                        set_as_default: false,
                        client_mutation_id: None,
                    },
                )
                .await
                .unwrap();
            assert!(added.record.has_certificate, "{algorithm}");
            let published = repo.list_active_jwks().await.unwrap();
            let binding = published
                .iter()
                .find(|binding| {
                    binding.key_oid == added.record.oid
                        && binding.jwk.algorithm() == Some(algorithm.as_str())
                })
                .unwrap();
            let (PublicJwk::Rsa {
                x5c, x5t, x5t_s256, ..
            }
            | PublicJwk::Ec {
                x5c, x5t, x5t_s256, ..
            }
            | PublicJwk::Okp {
                x5c, x5t, x5t_s256, ..
            }
            | PublicJwk::Akp {
                x5c, x5t, x5t_s256, ..
            }) = &binding.jwk;
            assert!(
                x5c.is_some() && x5t.is_some() && x5t_s256.is_some(),
                "{algorithm}"
            );
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_adding_a_signing_key_keeps_the_default_algorithm() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let creator = administrator(&db, &[ManagementScope::KeysWrite]).await;
        let service = key_management(Arc::new(PgKeyRepository::new(db.clone())));
        let default = || async {
            read_section::<OpenIdConnectSettings, _>(&db)
                .await
                .unwrap()
                .default_signing_algorithm
        };
        let add = |algorithm, set_as_default| {
            service.create_signing_key(
                &creator,
                CreateSigningKeyCommand {
                    algorithm,
                    key_algorithm: None,
                    set_as_default,
                    client_mutation_id: None,
                },
            )
        };

        add(JwaSigningAlgorithm::Es256, false).await.unwrap();
        assert_eq!(default().await, None, "no earlier key signs by default");

        // ML-DSA-65 ranks above ES256, so an unset default would move to it.
        add(JwaSigningAlgorithm::MlDsa65, false).await.unwrap();
        assert_eq!(default().await, Some(JwaSigningAlgorithm::Es256));

        add(JwaSigningAlgorithm::Ps256, true).await.unwrap();
        assert_eq!(default().await, Some(JwaSigningAlgorithm::Ps256));
        add(JwaSigningAlgorithm::MlDsa87, false).await.unwrap();
        assert_eq!(default().await, Some(JwaSigningAlgorithm::Ps256));
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_request_encryption_keys_live_apart_from_signing_keys() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let actor = administrator(
            &db,
            &[ManagementScope::KeysWrite, ManagementScope::KeysRevoke],
        )
        .await;
        let repo = Arc::new(PgKeyRepository::new(db.clone()));
        let service = key_management(repo.clone());
        let published = AsymmetricKeyService::new(
            repo.clone(),
            Arc::new(AsymmetricKeyGeneratorImpl),
            Arc::new(KeyJwkGeneratorImpl),
        );
        let published_oids = || async {
            published
                .list_published_jwks()
                .await
                .unwrap()
                .into_iter()
                .map(|binding| binding.key_oid)
                .collect::<HashSet<_>>()
        };
        let lifecycle = |key_oid| KeyLifecycleCommand {
            key_oid,
            client_mutation_id: None,
        };
        let listed = |key_use| {
            let repo = repo.clone();
            async move {
                repo.count(
                    ManagedKeyFilter {
                        key_use: Some(key_use),
                        statuses: vec![ManagedKeyStatus::Active],
                    },
                    Timestamp::now(),
                )
                .await
                .unwrap()
            }
        };

        // A classical signing key publishes signing bindings only.
        let signing = service
            .create_signing_key(
                &actor,
                CreateSigningKeyCommand {
                    algorithm: JwaSigningAlgorithm::Es256,
                    key_algorithm: None,
                    set_as_default: false,
                    client_mutation_id: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(signing.record.algorithms, ["ES256"]);
        assert_eq!(listed(ManagedKeyUse::RequestEncryption).await, 0);

        let refused = service
            .create_request_encryption_key(
                &actor,
                CreateRequestEncryptionKeyCommand {
                    algorithm: "ECDH-ES".to_owned(),
                    key_algorithm: AsymmetricKeyAlgorithm::Ed25519,
                    client_mutation_id: None,
                },
            )
            .await;
        assert!(refused.is_err(), "Ed25519 cannot decrypt");
        // A key serves one JWE algorithm, which its type must decrypt.
        for (algorithm, key_algorithm) in [
            ("HPKE-12", AsymmetricKeyAlgorithm::MlKem768X25519),
            ("RSA-OAEP", AsymmetricKeyAlgorithm::X25519),
            ("int", AsymmetricKeyAlgorithm::MlKem768),
        ] {
            let refused = service
                .create_request_encryption_key(
                    &actor,
                    CreateRequestEncryptionKeyCommand {
                        algorithm: algorithm.to_owned(),
                        key_algorithm,
                        client_mutation_id: None,
                    },
                )
                .await
                .expect_err(algorithm);
            let fields: Vec<&str> = refused
                .validation()
                .map(|validation| {
                    validation
                        .fields()
                        .iter()
                        .map(|field| field.field())
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(fields, ["algorithm"], "{algorithm}");
        }
        assert_eq!(listed(ManagedKeyUse::RequestEncryption).await, 0);

        for (key_algorithm, algorithm) in [
            (AsymmetricKeyAlgorithm::MlKem768X25519, "HPKE-9"),
            (AsymmetricKeyAlgorithm::MlKem1024, "HPKE-13-KE"),
            // The curve of the signing key above, for another use.
            (AsymmetricKeyAlgorithm::EcdsaP256, "ECDH-ES+A256KW"),
            (AsymmetricKeyAlgorithm::X25519, "ECDH-ES"),
        ] {
            let added = service
                .create_request_encryption_key(
                    &actor,
                    CreateRequestEncryptionKeyCommand {
                        algorithm: algorithm.to_owned(),
                        key_algorithm,
                        client_mutation_id: None,
                    },
                )
                .await
                .unwrap();
            let oid = added.record.oid;
            assert_eq!(added.record.key_use, ManagedKeyUse::RequestEncryption);
            assert_eq!(added.record.algorithms, [algorithm]);
            assert!(!added.record.has_certificate);
            assert!(added.in_use);
            assert_eq!(
                audit_count(&db, AuditAction::KeyCreate, Uuid::from(oid)).await,
                1
            );
            assert_eq!(listed(ManagedKeyUse::Signing).await, 1);
            assert_eq!(listed(ManagedKeyUse::RequestEncryption).await, 1);
            assert!(published_oids().await.contains(&oid));

            // The successor serves the same use. The old key leaves the
            // published set but still decrypts for clients that cached it.
            let (previous, successor) = service.rotate(&actor, lifecycle(oid)).await.unwrap();
            assert_eq!(previous.status, ManagedKeyStatus::Retired);
            assert!(!previous.in_use);
            assert_eq!(successor.record.key_use, ManagedKeyUse::RequestEncryption);
            assert_eq!(successor.record.algorithms, [algorithm]);
            let visible = published_oids().await;
            assert!(!visible.contains(&oid));
            assert!(visible.contains(&successor.record.oid));
            assert!(
                repo.list_active_jwks()
                    .await
                    .unwrap()
                    .iter()
                    .any(|binding| binding.key_oid == oid)
            );

            // The feature is optional, so its last key can be revoked.
            for key_oid in [oid, successor.record.oid] {
                service.revoke(&actor, lifecycle(key_oid)).await.unwrap();
            }
            assert!(!published_oids().await.contains(&successor.record.oid));
        }

        // The signing key is protected as before.
        let last = service.revoke(&actor, lifecycle(signing.record.oid)).await;
        assert!(last.is_err());
        // A retired signing key stays published, so its tokens verify.
        let (retired, _) = service
            .rotate(&actor, lifecycle(signing.record.oid))
            .await
            .unwrap();
        assert!(published_oids().await.contains(&retired.record.oid));
    })
    .await;
}

fn revoke(authority: &ManagementAuthority, oid: KeyOid) -> RevokeKeyTransaction {
    RevokeKeyTransaction {
        authority: authority.clone(),
        key_oid: oid,
        now: Timestamp::now(),
    }
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_key_lifecycle_always_keeps_a_key_in_use() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let repo = PgKeyRepository::new(db.clone());
        let owner = administrator(
            &db,
            &[ManagementScope::KeysWrite, ManagementScope::KeysRevoke],
        )
        .await;
        let original = symmetric_key(&db).await;

        // A key in use cannot be revoked; it must be replaced first.
        let in_use = repo
            .revoke_managed(revoke(&owner, original))
            .await
            .unwrap_err();
        assert!(
            matches!(in_use, KeyRepositoryError::LastActiveKey),
            "{in_use:?}"
        );

        // Rotation is human-only.
        let robot = machine(&db, &[ManagementScope::KeysWrite]).await;
        let denied = rotate(&db, &robot, original).await.unwrap_err();
        assert!(
            matches!(denied, KeyRepositoryError::Authorization(_)),
            "{denied:?}"
        );

        let rotated = rotate(&db, &owner, original).await.unwrap();
        let now = Timestamp::now();
        assert_eq!(rotated.previous.status(now), ManagedKeyStatus::Retired);
        assert_eq!(rotated.successor.status(now), ManagedKeyStatus::Active);
        assert_eq!(rotated.successor.rotated_from, Some(original));
        assert_eq!(rotated.successor.algorithms, ["XChaCha20-Poly1305"]);
        assert!(rotated.previous.expires_at.unwrap() <= now + SignedDuration::from_hours(24 * 30));
        assert_eq!(
            audit_count(&db, AuditAction::KeyRotate, Uuid::from(original)).await,
            1
        );

        // A retired key is not rotated twice.
        let again = rotate(&db, &owner, original).await.unwrap_err();
        assert!(matches!(again, KeyRepositoryError::NotActive), "{again:?}");

        let active = repo
            .list(ManagedKeyQuery {
                filter: ManagedKeyFilter {
                    key_use: Some(ManagedKeyUse::DataProtection),
                    statuses: vec![ManagedKeyStatus::Active],
                },
                now,
                window: identity_domain::pagination::PageWindow {
                    direction: identity_domain::pagination::PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap();
        assert_eq!(
            active
                .items
                .iter()
                .map(|entry| entry.item.oid)
                .collect::<Vec<_>>(),
            [rotated.successor.oid]
        );

        let revoked = repo.revoke_managed(revoke(&owner, original)).await.unwrap();
        assert_eq!(revoked.status(Timestamp::now()), ManagedKeyStatus::Revoked);
        assert_eq!(
            audit_count(&db, AuditAction::KeyRevoke, Uuid::from(original)).await,
            1
        );
        let twice = repo
            .revoke_managed(revoke(&owner, original))
            .await
            .unwrap_err();
        assert!(
            matches!(twice, KeyRepositoryError::AlreadyRevoked),
            "{twice:?}"
        );
        assert_eq!(
            audit_count(&db, AuditAction::KeyRevoke, Uuid::from(original)).await,
            1
        );

        // Rotate and revoke replaces the key in use and ends it at once.
        let current = rotated.successor.oid;
        let now = Timestamp::now();
        let material = successor_material(
            &KeyRotationMaterialGeneratorImpl::default(),
            &sealer(),
            &repo.find_by_oid(current).await.unwrap().unwrap(),
            now,
        )
        .unwrap();
        let replaced = repo
            .rotate(RotateKeyTransaction {
                authority: owner.clone(),
                key_oid: current,
                material,
                revoke_previous: true,
                now,
            })
            .await
            .unwrap();
        assert_eq!(
            replaced.previous.status(Timestamp::now()),
            ManagedKeyStatus::Revoked
        );
        assert_eq!(
            replaced.successor.status(Timestamp::now()),
            ManagedKeyStatus::Active
        );
        assert_eq!(
            audit_count(&db, AuditAction::KeyRotate, Uuid::from(current)).await,
            1
        );
        assert_eq!(
            audit_count(&db, AuditAction::KeyRevoke, Uuid::from(current)).await,
            1
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_signing_key_rotation_publishes_new_key_ids() {
    isolated(|db| async move {
        seed::run_all(
            &db,
            &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap(),
        )
        .await
        .unwrap();
        owner(&db).await;
        let owner = administrator(&db, &[ManagementScope::KeysWrite]).await;
        let data = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm: AsymmetricKeyAlgorithm::EcdsaP256,
                signing: None,
            })
            .unwrap();
        let signing = stored_key(&db, KeyData::Asymmetric(data)).await;

        let rotated = rotate(&db, &owner, signing).await.unwrap();
        assert_eq!(rotated.successor.key_use, ManagedKeyUse::Signing);
        assert_eq!(rotated.successor.algorithms, ["ES256"]);
        assert!(!rotated.successor.key_ids.is_empty());
        assert!(
            rotated
                .successor
                .key_ids
                .iter()
                .all(|kid| identity_domain::protocol::identifier::parse_key_id(kid).is_ok())
        );

        // Another algorithm is added beside it. ES256 still signs by default,
        // so its last key can go only after the default has moved on.
        let creator = administrator(
            &db,
            &[ManagementScope::KeysWrite, ManagementScope::KeysRevoke],
        )
        .await;
        let repo = PgKeyRepository::new(db.clone());
        let ed25519 = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm: AsymmetricKeyAlgorithm::Ed25519,
                signing: None,
            })
            .unwrap();
        let jwks = KeyJwkGeneratorImpl
            .generate(&ed25519.private_key, None)
            .unwrap();
        let added = repo
            .create_managed(create_transaction(
                &creator,
                KeyData::Asymmetric(ed25519),
                jwks,
            ))
            .await
            .unwrap();
        assert_eq!(added.status(Timestamp::now()), ManagedKeyStatus::Active);
        assert_eq!(added.algorithms.first().map(String::as_str), Some("EdDSA"));
        assert_eq!(
            audit_count(&db, AuditAction::KeyCreate, Uuid::from(added.oid)).await,
            1
        );

        let make_default = |algorithm| {
            repo.set_default_signing_algorithm(SetDefaultSigningAlgorithmTransaction {
                authority: creator.clone(),
                algorithm,
                now: Timestamp::now(),
            })
        };
        assert!(matches!(
            repo.revoke_managed(revoke(&creator, rotated.successor.oid))
                .await,
            Err(KeyRepositoryError::DefaultSigningAlgorithmLastKey(
                JwaSigningAlgorithm::Es256
            ))
        ));
        make_default(JwaSigningAlgorithm::EdDsa).await.unwrap();
        let revoked = repo
            .revoke_managed(revoke(&creator, rotated.successor.oid))
            .await
            .unwrap();
        assert_eq!(revoked.status(Timestamp::now()), ManagedKeyStatus::Revoked);
        // A key created for one RSA algorithm keeps that algorithm when it
        // is rotated, although the key could sign with every RS and PS one.
        let rsa = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec::for_signing(
                JwaSigningAlgorithm::Ps256,
                AsymmetricKeyAlgorithm::Rsa2048,
            ))
            .unwrap();
        let jwks = KeyJwkGeneratorImpl
            .generate_for(&rsa.private_key, None, &[JwaSigningAlgorithm::Ps256])
            .unwrap();
        let ps256 = repo
            .create_managed(create_transaction(&creator, KeyData::Asymmetric(rsa), jwks))
            .await
            .unwrap();
        let signing_algorithms =
            |record: &identity_application::key::management::ManagedKeyRecord| {
                record
                    .algorithms
                    .iter()
                    .filter(|algorithm| algorithm.parse::<JwaSigningAlgorithm>().is_ok())
                    .cloned()
                    .collect::<Vec<_>>()
            };
        assert_eq!(signing_algorithms(&ps256), ["PS256"]);
        let rotator = administrator(&db, &[ManagementScope::KeysWrite]).await;
        let rotated_rsa = rotate(&db, &rotator, ps256.oid).await.unwrap();
        assert_eq!(signing_algorithms(&rotated_rsa.successor), ["PS256"]);

        // The RSA successor remains, so the EdDSA key can go; the successor
        // is then the last active signing key and cannot.
        make_default(JwaSigningAlgorithm::Ps256).await.unwrap();
        repo.revoke_managed(revoke(&creator, added.oid))
            .await
            .unwrap();
        let last = repo
            .revoke_managed(revoke(&creator, rotated_rsa.successor.oid))
            .await
            .unwrap_err();
        assert!(
            matches!(last, KeyRepositoryError::LastActiveKey),
            "{last:?}"
        );
    })
    .await;
}
