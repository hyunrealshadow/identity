//! Pseudonymization keys and pseudonym conversion against PostgreSQL: Identity
//! makes and rotates its own key, the key never counts as a data protection
//! key, and a conversion is disclosed only to a permitted person, audited.

use std::sync::Arc;

use identity_application::{
    key::{
        management::{
            ManagedKeyFilter, ManagedKeyQuery, ManagedKeyStatus, ManagedKeyUse,
            RevokeKeyTransaction,
        },
        rotation::KeyRotationService,
        runtime::RuntimeKeyRingProvider,
        symmetric::generate_symmetric_key,
    },
    openid_connect::settings::OpenIdConnectSettings,
    pseudonym::{PseudonymService, PseudonymServiceDependencies},
    secret::SecretSealer,
    setting::Setting,
};
use identity_domain::{
    audit::AuditAction,
    authorization::ManagementScope,
    key::{
        KeyDescriptor, KeyOid, SymmetricKeyAlgorithm,
        repository::{KeyRepository, KeyRepositoryError},
    },
    pagination::{PageDirection, PageWindow},
    pseudonym::{PseudonymSubject, PseudonymSubjectKind},
};
use identity_infrastructure::{
    crypto::key_rotation::KeyRotationMaterialGeneratorImpl,
    database::{
        repository::{key::PgKeyRepository, pseudonym::PgPseudonymRepository},
        seed,
    },
    key::CachedRuntimeKeyRingProvider,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::DatabaseConnection;
use uuid::Uuid;

use super::{
    client_management::{administrator, machine, owner, scalar, sql},
    common::isolated,
};

struct Keys {
    repository: Arc<PgKeyRepository>,
    ring: Arc<CachedRuntimeKeyRingProvider>,
    rotation: KeyRotationService,
    sealer: Arc<SecretSealer>,
}

async fn keys(db: &DatabaseConnection) -> Keys {
    let sealer = identity_infrastructure::secret::ephemeral_secret_sealer().unwrap();
    let repository = Arc::new(PgKeyRepository::new(db.clone()));
    let ring = Arc::new(
        CachedRuntimeKeyRingProvider::new(
            db.clone(),
            Setting::<OpenIdConnectSettings>::default(),
            Arc::clone(&sealer),
        )
        .await
        .unwrap(),
    );
    Keys {
        rotation: KeyRotationService::new(
            repository.clone(),
            Arc::new(KeyRotationMaterialGeneratorImpl::default()),
            Arc::clone(&sealer),
            ring.clone(),
        ),
        repository,
        ring,
        sealer,
    }
}

async fn list(repository: &PgKeyRepository, key_use: ManagedKeyUse) -> Vec<KeyDescriptor> {
    repository
        .list(ManagedKeyQuery {
            filter: ManagedKeyFilter {
                key_use: Some(key_use),
                statuses: vec![],
            },
            now: Timestamp::now(),
            window: PageWindow {
                direction: PageDirection::Forward,
                after: None,
                before: None,
                limit: 10,
            },
        })
        .await
        .unwrap()
        .items
        .into_iter()
        .map(|item| item.item)
        .collect()
}

async fn audit_actor(db: &DatabaseConnection, action: AuditAction, target: Uuid) -> String {
    scalar(
        db,
        &format!(
            "SELECT string_agg(actor_kind, ',') AS value FROM audit WHERE action='{action}' AND target_oid='{target}'"
        ),
    )
    .await
}

async fn conversions(db: &DatabaseConnection) -> i64 {
    scalar(
        db,
        "SELECT count(*)::bigint AS value FROM audit WHERE action LIKE '%_pseudonym_%'",
    )
    .await
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn identity_makes_and_rotates_its_own_pseudonymization_key() {
    isolated(|db| async move {
        let keys = keys(&db).await;
        assert!(keys.rotation.ensure_pseudonymization_key().await.unwrap());
        assert!(!keys.rotation.ensure_pseudonymization_key().await.unwrap());

        let ring = keys.ring.current_value();
        let first = ring.pseudonymization().current().unwrap().descriptor.oid;
        assert!(ring.data_protection().keys().is_empty());
        assert_eq!(
            audit_actor(&db, AuditAction::KeyCreate, first.as_uuid()).await,
            "system"
        );

        // An instance that still sees no key does not add a second one.
        let oid = KeyOid::generate();
        let data = keys
            .sealer
            .seal_record(
                oid.as_uuid(),
                generate_symmetric_key(SymmetricKeyAlgorithm::HmacSha256),
            )
            .unwrap();
        assert!(
            !keys
                .repository
                .create_symmetric_if_absent(oid, &data, Timestamp::now())
                .await
                .unwrap()
        );

        sql(
            &db,
            &format!(
                "UPDATE key SET created_at = now() - interval '61 days' WHERE oid = '{}'",
                first.as_uuid()
            ),
        )
        .await;
        assert_eq!(keys.rotation.maintain().await.unwrap(), 1);

        let ring = keys.ring.current_value();
        let ring = ring.pseudonymization();
        let second = &ring.current().unwrap().descriptor;
        assert_eq!(second.rotated_from, Some(first));
        // The replaced key keeps converting the pseudonyms it made.
        assert!(ring.key(first).is_some());
        assert_eq!(ring.keys().len(), 2);
        assert_eq!(
            audit_actor(&db, AuditAction::KeyRotate, first.as_uuid()).await,
            "system"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn symmetric_keys_of_one_use_do_not_stand_in_for_the_other() {
    isolated(|db| async move {
        let keys = keys(&db).await;
        seed::run_all(&db, &keys.sealer).await.unwrap();
        owner(&db).await;
        keys.rotation.ensure_pseudonymization_key().await.unwrap();
        let oid = KeyOid::generate();
        let data = keys
            .sealer
            .seal_record(
                oid.as_uuid(),
                generate_symmetric_key(SymmetricKeyAlgorithm::XChaCha20Poly1305),
            )
            .unwrap();
        keys.repository
            .create(
                oid,
                &data,
                Some(Timestamp::now() + SignedDuration::from_hours(24)),
            )
            .await
            .unwrap();

        let protection = list(&keys.repository, ManagedKeyUse::DataProtection).await;
        let pseudonymization = list(&keys.repository, ManagedKeyUse::Pseudonymization).await;
        assert_eq!(
            protection.iter().map(|key| key.oid).collect::<Vec<_>>(),
            [oid]
        );
        assert_eq!(pseudonymization.len(), 1);
        assert_eq!(pseudonymization[0].algorithms, ["HMAC-SHA256"]);
        assert_eq!(
            pseudonymization[0].status(Timestamp::now()),
            ManagedKeyStatus::Active
        );

        // Each is the last active key of its use, although both are symmetric.
        let authority = administrator(&db, &[ManagementScope::KeysRevoke]).await;
        for key_oid in [oid, pseudonymization[0].oid] {
            let error = keys
                .repository
                .revoke_managed(RevokeKeyTransaction {
                    authority: authority.clone(),
                    key_oid,
                    now: Timestamp::now(),
                })
                .await
                .unwrap_err();
            assert!(
                matches!(error, KeyRepositoryError::LastActiveKey),
                "{error:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn a_conversion_needs_its_own_permission_and_is_audited() {
    isolated(|db| async move {
        let keys = keys(&db).await;
        seed::run_all(&db, &keys.sealer).await.unwrap();
        owner(&db).await;
        keys.rotation.ensure_pseudonymization_key().await.unwrap();
        let service = PseudonymService::new(PseudonymServiceDependencies {
            repository: Arc::new(PgPseudonymRepository::new(db.clone())),
            runtime_key_ring: keys.ring.clone(),
        });
        let user: Uuid = scalar(&db, r#"SELECT oid AS value FROM "user" WHERE name='owner'"#).await;
        let subject = PseudonymSubject {
            kind: PseudonymSubjectKind::User,
            oid: user,
        };

        // Neither the audit permission nor a machine principal is enough.
        let auditor = administrator(&db, &[ManagementScope::AuditRead]).await;
        assert!(service.generate(&auditor, subject, None).await.is_err());
        let robot = machine(&db, &[ManagementScope::PseudonymsConvert]).await;
        assert!(service.generate(&robot, subject, None).await.is_err());
        assert_eq!(conversions(&db).await, 0);

        let authority = administrator(&db, &[ManagementScope::PseudonymsConvert]).await;
        let generated = service.generate(&authority, subject, None).await.unwrap();
        let pseudonym = generated[0].pseudonym.to_string();
        assert!(service.resolve(&auditor, &pseudonym, None).await.is_err());
        let resolved = service.resolve(&authority, &pseudonym, None).await.unwrap();
        assert_eq!(resolved.subject, Some(subject));
        for action in [
            AuditAction::UserPseudonymGenerate,
            AuditAction::UserPseudonymResolve,
        ] {
            assert_eq!(audit_actor(&db, action, user).await, "user");
        }
        assert_eq!(conversions(&db).await, 2);

        // Only the Owner role carries the permission by default.
        let roles: String = scalar(
            &db,
            "SELECT string_agg(r.name, ',') AS value FROM role r \
             JOIN role_permission p ON p.role_id = r.id JOIN scope s ON s.id = p.scope_id \
             WHERE s.code = 'pseudonym.convert'",
        )
        .await;
        assert_eq!(roles, "Owner");
    })
    .await;
}
