//! Instance settings and key management writes against PostgreSQL: live
//! authority recheck, human-only scopes, optimistic locking, key lifecycle
//! invariants and the semantic audit written with each change.

use identity_application::{
    authorization::ManagementAuthority,
    key::{
        asymmetric::KeyJwkGenerator,
        management::{
            CreateKeyTransaction, ManagedKeyFilter, ManagedKeyQuery, ManagedKeyStatus,
            ManagedKeyUse, RevokeKeyTransaction, RotateKeyTransaction,
        },
        rotation::KeyRotationMaterialGenerator,
    },
    setting::{
        EmailDeliverySettings, EmailSecret, SettingChanges, SignInSettings, SmtpAuthentication,
        management::{
            EditableSettingGroup, InstanceSettingRepository, InstanceSettingRepositoryError,
            InstanceSettingsState, UpdateInstanceSettingsTransaction,
        },
    },
};
use identity_domain::{
    audit::AuditAction,
    authorization::ManagementScope,
    key::{
        AsymmetricKeyAlgorithm, JwaSigningAlgorithm, KeyData, KeyOid, SymmetricKeyAlgorithm,
        SymmetricKeyData,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
        repository::{KeyRepository, KeyRepositoryError},
    },
};
use identity_infrastructure::{
    crypto::{
        key::AsymmetricKeyGeneratorImpl, key_jwk::KeyJwkGeneratorImpl,
        key_rotation::KeyRotationMaterialGeneratorImpl,
    },
    database::{
        repository::{key::PgKeyRepository, setting::PgInstanceSettingRepository},
        seed,
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use super::{
    client_management::{administrator, machine, owner},
    common::isolated,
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
        EditableSettingGroup::Protocol,
        expected_version,
        Box::new(|state| {
            let mut next = state.openid_connect.clone();
            next.dynamic_registration.enabled = true;
            Ok(SettingChanges::default().set_section(&next)?)
        }),
    )
}

async fn load_state(repo: &PgInstanceSettingRepository) -> InstanceSettingsState {
    InstanceSettingsState::from(&repo.load_snapshot().await.unwrap())
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_instance_settings_are_versioned_audited_and_human_only() {
    isolated(|db| async move {
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = EditableSettingGroup::Protocol;
        let before = load_state(&repo).await;
        assert!(!before.openid_connect.dynamic_registration.enabled);
        let version = group.version(&before);

        // Settings writes are human-only: a machine principal holding the
        // scope row is rejected and nothing changes.
        let robot = machine(&db, &[ManagementScope::SettingsWrite]).await;
        let denied = repo.update(enable_registration(&robot, version)).await.unwrap_err();
        assert!(matches!(denied, InstanceSettingRepositoryError::Authorization(_)), "{denied:?}");
        assert_eq!(group.version(&load_state(&repo).await), version);

        let owner = administrator(&db, &[ManagementScope::SettingsWrite]).await;
        let after = InstanceSettingsState::from(
            &repo.update(enable_registration(&owner, version)).await.unwrap(),
        );
        assert!(after.openid_connect.dynamic_registration.enabled);
        let next = group.version(&after);
        assert_ne!(next, version);
        // Untouched groups keep their version.
        assert_eq!(
            EditableSettingGroup::Authentication.version(&after),
            EditableSettingGroup::Authentication.version(&before)
        );
        assert_eq!(load_state(&repo).await, after);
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
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = EditableSettingGroup::Authentication;
        let before = load_state(&repo).await;
        assert!(before.authentication.sign_in.identifier_enumeration_allowed);

        let owner = administrator(&db, &[ManagementScope::SettingsWrite]).await;
        let after = InstanceSettingsState::from(
            &repo
                .update(UpdateInstanceSettingsTransaction::for_group(
                    owner,
                    group,
                    group.version(&before),
                    Box::new(|_| {
                        Ok(SettingChanges::default().set_section_field(
                            &SignInSettings {
                                identifier_enumeration_allowed: false,
                                ..SignInSettings::default()
                            },
                            "identifier_enumeration_allowed",
                        )?)
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(!after.authentication.sign_in.identifier_enumeration_allowed);
        assert_eq!(load_state(&repo).await, after);
        assert_ne!(group.version(&after), group.version(&before));
        assert_eq!(
            EditableSettingGroup::Protocol.version(&after),
            EditableSettingGroup::Protocol.version(&before)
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
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        let repo = PgInstanceSettingRepository::with_application_registry(db.clone());
        let group = EditableSettingGroup::Email;
        let before = load_state(&repo).await;
        assert!(!before.email_delivery.is_configured());

        let owner = administrator(&db, &[ManagementScope::SettingsWrite]).await;
        let after = InstanceSettingsState::from(
            &repo
                .update(UpdateInstanceSettingsTransaction::for_group(
                    owner.clone(),
                    group,
                    group.version(&before),
                    Box::new(|_| {
                        Ok(
                            SettingChanges::default().set_section(&EmailDeliverySettings {
                                enabled: true,
                                host: "smtp.example.test".to_owned(),
                                sender_address: "identity@example.test".to_owned(),
                                authentication: SmtpAuthentication::Password {
                                    username: "mailer".to_owned(),
                                    password: EmailSecret::new("protected-secret-token".to_owned()),
                                },
                                ..EmailDeliverySettings::default()
                            })?,
                        )
                    }),
                ))
                .await
                .unwrap(),
        );
        assert!(after.email_delivery.is_configured());
        assert_eq!(load_state(&repo).await, after);
        assert_ne!(group.version(&after), group.version(&before));
        for other in [
            EditableSettingGroup::Authentication,
            EditableSettingGroup::Protocol,
        ] {
            assert_eq!(other.version(&after), other.version(&before));
        }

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
        assert!(!text.contains("protected-secret-token"), "{text}");

        // A stale editor loses without writing or auditing.
        let stale = repo
            .update(UpdateInstanceSettingsTransaction::for_group(
                owner,
                group,
                group.version(&before),
                Box::new(|state| {
                    let mut next = state.email_delivery.clone();
                    next.enabled = false;
                    Ok(SettingChanges::default().set_section(&next)?)
                }),
            ))
            .await
            .unwrap_err();
        assert!(matches!(
            stale,
            InstanceSettingRepositoryError::VersionConflict { .. }
        ));
        assert!(load_state(&repo).await.email_delivery.enabled);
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

async fn symmetric_key(db: &DatabaseConnection) -> KeyOid {
    PgKeyRepository::new(db.clone())
        .create(
            &KeyData::Symmetric(SymmetricKeyData {
                key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
            Some(Timestamp::now() + SignedDuration::from_hours(24 * 90)),
        )
        .await
        .unwrap()
        .descriptor
        .oid
}

async fn rotate(
    db: &DatabaseConnection,
    authority: &ManagementAuthority,
    oid: KeyOid,
) -> Result<identity_application::key::management::KeyRotationResult, KeyRepositoryError> {
    let repo = PgKeyRepository::new(db.clone());
    let key = repo.find_by_oid(oid).await.unwrap().unwrap();
    let now = Timestamp::now();
    let material = KeyRotationMaterialGeneratorImpl
        .generate(&key, now, now + identity_domain::key::KEY_LIFETIME)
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
        seed::run_all(&db).await.unwrap();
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
                    key_use: Some(ManagedKeyUse::Encryption),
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
        let material = KeyRotationMaterialGeneratorImpl
            .generate(
                &repo.find_by_oid(current).await.unwrap().unwrap(),
                now,
                now + identity_domain::key::KEY_LIFETIME,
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
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        let owner = administrator(&db, &[ManagementScope::KeysWrite]).await;
        let data = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm: AsymmetricKeyAlgorithm::EcdsaP256,
                signing: None,
            })
            .unwrap();
        let signing = PgKeyRepository::new(db.clone())
            .create(
                &KeyData::Asymmetric(data),
                Some(Timestamp::now() + SignedDuration::from_hours(24 * 90)),
            )
            .await
            .unwrap()
            .descriptor
            .oid;

        let rotated = rotate(&db, &owner, signing).await.unwrap();
        assert_eq!(rotated.successor.key_use, ManagedKeyUse::Signing);
        // The signing algorithm leads; an EC key also publishes ECDH-ES bindings.
        assert_eq!(
            rotated.successor.algorithms.first().map(String::as_str),
            Some("ES256")
        );
        assert!(!rotated.successor.key_ids.is_empty());
        assert!(
            rotated
                .successor
                .key_ids
                .iter()
                .all(|kid| identity_domain::protocol::identifier::parse_key_id(kid).is_ok())
        );

        // Another algorithm is added beside it; once it exists, the ES256
        // key in use can be revoked without leaving signing without a key.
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
            .generate(&ed25519.private_key, "pending", None)
            .unwrap();
        let added = repo
            .create_managed(CreateKeyTransaction {
                authority: creator.clone(),
                data: KeyData::Asymmetric(ed25519),
                jwks,
                set_as_default: None,
                now: Timestamp::now(),
            })
            .await
            .unwrap();
        assert_eq!(added.status(Timestamp::now()), ManagedKeyStatus::Active);
        assert_eq!(added.algorithms.first().map(String::as_str), Some("EdDSA"));
        assert_eq!(
            audit_count(&db, AuditAction::KeyCreate, Uuid::from(added.oid)).await,
            1
        );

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
            .generate_for(
                &rsa.private_key,
                "pending",
                None,
                &[JwaSigningAlgorithm::Ps256],
            )
            .unwrap();
        let ps256 = repo
            .create_managed(CreateKeyTransaction {
                authority: creator.clone(),
                data: KeyData::Asymmetric(rsa),
                jwks,
                set_as_default: None,
                now: Timestamp::now(),
            })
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
