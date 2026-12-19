use std::sync::Arc;

use super::{isolated, sql};
use base64::{Engine, engine::general_purpose::STANDARD};
use identity_application::secret::SecretSealer;
use identity_domain::secret::{
    KekId, KekUsage, SealedSecret, SecretExpectation, SecretOwner, SecretOwnerKind, SecretPurpose,
    SecretRef, SecretRepository, SecretRepositoryError,
};
use identity_infrastructure::{
    database::repository::secret::{
        PgSecretRepository,
        rows::{self, SecretRowError},
    },
    secret::{StaticKeyEncryptionKeyRing, secret_sealer},
};
use jiff::Timestamp;
use sea_orm::TransactionTrait;
use uuid::Uuid;
use zeroize::Zeroizing;

fn kid(value: &str) -> KekId {
    KekId::new(value).unwrap()
}

/// A sealer holding the keys `keys`, sealing new secrets with `active`.
fn sealer(active: &str, keys: &[(&str, u8)]) -> Arc<SecretSealer> {
    let encoded = keys
        .iter()
        .map(|(id, byte)| {
            (
                kid(id),
                Zeroizing::new(STANDARD.encode([*byte; 32]).into_bytes()),
            )
        })
        .collect();
    secret_sealer(StaticKeyEncryptionKeyRing::new(kid(active), encoded).unwrap())
}

fn client_credential(oid: Uuid) -> SecretOwner {
    SecretOwner::new(SecretOwnerKind::ClientCredential, oid)
}

fn expect(sealed: &SealedSecret) -> SecretExpectation {
    SecretExpectation::new(sealed.reference, sealed.owner, sealed.purpose)
}

fn seal(sealer: &SecretSealer, owner: SecretOwner, plaintext: &[u8]) -> SealedSecret {
    sealer
        .seal(owner, SecretPurpose::ClientSecret, plaintext)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_secrets_are_stored_only_with_their_owner_transaction() {
    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgSecretRepository::new(db.clone());
        let owner = client_credential(Uuid::new_v4());
        let abandoned = seal(&sealer, owner, b"abandoned");
        let kept = seal(&sealer, owner, b"kept");

        let tx = db.begin().await.unwrap();
        rows::insert(&tx, &abandoned, Timestamp::now())
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        let tx = db.begin().await.unwrap();
        rows::insert(&tx, &kept, Timestamp::now()).await.unwrap();
        tx.commit().await.unwrap();

        let stored = repository
            .find_many(&[
                abandoned.reference,
                kept.reference,
                kept.reference,
                SecretRef::generate(),
            ])
            .await
            .unwrap();
        assert_eq!(stored, vec![kept.clone()]);
        assert_eq!(
            sealer.open(&expect(&kept), &stored[0]).unwrap().expose(),
            b"kept"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_only_the_owner_can_detach_its_secret() {
    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgSecretRepository::new(db.clone());
        let owner = client_credential(Uuid::new_v4());
        let other = client_credential(Uuid::new_v4());
        let current = seal(&sealer, owner, b"current");
        let foreign = seal(&sealer, other, b"foreign");
        rows::insert(&db, &current, Timestamp::now()).await.unwrap();
        rows::insert(&db, &foreign, Timestamp::now()).await.unwrap();

        for (claimed_owner, purpose) in [
            (other, SecretPurpose::ClientSecret),
            (owner, SecretPurpose::OtpSeed),
            (
                SecretOwner::new(SecretOwnerKind::UserCredential, owner.oid),
                SecretPurpose::ClientSecret,
            ),
        ] {
            assert!(matches!(
                rows::delete_detached(&db, claimed_owner, purpose, current.reference).await,
                Err(SecretRowError::NotAttached(reference)) if reference == current.reference
            ));
        }

        // Replacing with another owner's reference fails, and the owner's
        // transaction rolls the new secret back with it.
        let replacement = seal(&sealer, owner, b"replacement");
        let tx = db.begin().await.unwrap();
        assert!(matches!(
            rows::replace(&tx, &replacement, Some(foreign.reference), Timestamp::now()).await,
            Err(SecretRowError::NotAttached(_))
        ));
        tx.rollback().await.unwrap();

        let tx = db.begin().await.unwrap();
        rows::replace(&tx, &replacement, Some(current.reference), Timestamp::now())
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let stored = repository
            .find_many(&[current.reference, foreign.reference, replacement.reference])
            .await
            .unwrap();
        let mut expected = vec![foreign.clone(), replacement.clone()];
        expected.sort_by_key(|sealed| sealed.reference);
        assert_eq!(stored, expected);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_deleting_owners_removes_only_their_secrets() {
    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let gone = [Uuid::new_v4(), Uuid::new_v4()];
        let staying = Uuid::new_v4();
        let mut all = Vec::new();
        for oid in gone.iter().chain([&staying]) {
            let sealed = seal(&sealer, client_credential(*oid), b"secret");
            rows::insert(&db, &sealed, Timestamp::now()).await.unwrap();
            all.push(sealed);
        }
        // Same OID, other kind of owner.
        let otp = sealer
            .seal(
                SecretOwner::new(SecretOwnerKind::UserCredential, gone[0]),
                SecretPurpose::OtpSeed,
                b"seed",
            )
            .unwrap();
        rows::insert(&db, &otp, Timestamp::now()).await.unwrap();

        let loaded = rows::load_owned_by_many(&db, SecretOwnerKind::ClientCredential, &gone)
            .await
            .unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.iter().all(|sealed| gone.contains(&sealed.owner.oid)
            && sealed.owner.kind == SecretOwnerKind::ClientCredential));

        let tx = db.begin().await.unwrap();
        let removed = rows::delete_owned_by_many(&tx, SecretOwnerKind::ClientCredential, &gone)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(removed, 2);

        let remaining = PgSecretRepository::new(db.clone())
            .find_many(&[
                all[0].reference,
                all[1].reference,
                all[2].reference,
                otp.reference,
            ])
            .await
            .unwrap();
        let mut expected = vec![all[2].clone(), otp.clone()];
        expected.sort_by_key(|sealed| sealed.reference);
        assert_eq!(remaining, expected);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_rewrap_scans_every_old_secret_once_and_concurrent_rewraps_apply_once() {
    isolated(|db| async move {
        let old = sealer("v1", &[("v1", 0x11)]);
        let rotated = sealer("v2", &[("v1", 0x11), ("v2", 0x22)]);
        let repository = PgSecretRepository::new(db.clone());
        let mut old_secrets = Vec::new();
        for index in 0..5_u8 {
            let sealed = seal(&old, client_credential(Uuid::new_v4()), &[index]);
            rows::insert(&db, &sealed, Timestamp::now()).await.unwrap();
            old_secrets.push(sealed);
        }
        let current = seal(&rotated, client_credential(Uuid::new_v4()), b"current");
        rows::insert(&db, &current, Timestamp::now()).await.unwrap();

        let mut scanned = Vec::new();
        let mut after = None;
        loop {
            let page = repository
                .list_wrapped_with(&[kid("v1")], after, 2)
                .await
                .unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.reference);
            scanned.extend(page);
        }
        old_secrets.sort_by_key(|sealed| sealed.reference);
        assert_eq!(scanned, old_secrets);

        // Two rewrap jobs race for the same secret: one wins, and the row
        // still opens afterwards.
        let target = &old_secrets[0];
        let first = rotated.rewrap(target).unwrap().unwrap();
        let second = rotated.rewrap(target).unwrap().unwrap();
        let (a, b) = tokio::join!(
            repository.replace_wrapping(target, &first),
            repository.replace_wrapping(target, &second),
        );
        assert_eq!(
            [a.unwrap(), b.unwrap()].iter().filter(|won| **won).count(),
            1
        );
        let stored = repository.find_many(&[target.reference]).await.unwrap();
        assert!(stored[0] == first || stored[0] == second);
        assert_eq!(
            rotated.open(&expect(target), &stored[0]).unwrap().expose(),
            target_plaintext(&old, target)
        );
        assert!(old.open(&expect(target), &stored[0]).is_err());

        // A secret deleted by its owner meanwhile is not brought back.
        let deleted = &old_secrets[1];
        rows::delete_detached(&db, deleted.owner, deleted.purpose, deleted.reference)
            .await
            .unwrap();
        let late = rotated.rewrap(deleted).unwrap().unwrap();
        assert!(!repository.replace_wrapping(deleted, &late).await.unwrap());
        assert!(
            repository
                .find_many(&[deleted.reference])
                .await
                .unwrap()
                .is_empty()
        );

        // A rewrap may change nothing but the wrapping.
        let mut tampered = rotated.rewrap(&old_secrets[2]).unwrap().unwrap();
        tampered.ciphertext[0] ^= 1;
        assert!(matches!(
            repository
                .replace_wrapping(&old_secrets[2], &tampered)
                .await,
            Err(SecretRepositoryError::Storage(_))
        ));

        assert_eq!(
            repository.kek_usage().await.unwrap(),
            vec![
                KekUsage {
                    kid: kid("v1"),
                    secrets: 3
                },
                KekUsage {
                    kid: kid("v2"),
                    secrets: 2
                },
            ]
        );
    })
    .await;
}

/// A sealed key stored through its repository, holding its private key.
async fn stored_key(
    db: &sea_orm::DatabaseConnection,
    sealer: &SecretSealer,
) -> (identity_domain::key::KeyOid, identity_domain::key::KeyData) {
    use identity_domain::key::{
        AsymmetricKeyAlgorithm, KeyData, KeyOid, KeyRepository,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };
    use identity_infrastructure::{
        crypto::key::AsymmetricKeyGeneratorImpl, database::repository::key::PgKeyRepository,
    };

    let data = KeyData::Asymmetric(
        AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm: AsymmetricKeyAlgorithm::Ed25519,
                signing: None,
            })
            .unwrap(),
    );
    let oid = KeyOid::generate();
    PgKeyRepository::new(db.clone())
        .create(
            oid,
            &sealer.seal_record(oid.as_uuid(), data.clone()).unwrap(),
            None,
        )
        .await
        .unwrap();
    (oid, data)
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_secrets_no_owner_references_are_counted_as_unowned() {
    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgSecretRepository::new(db.clone());
        let (key, _) = stored_key(&db, &sealer).await;
        assert_eq!(repository.count_unowned().await.unwrap(), 0);

        // Its owner holds another secret for the purpose.
        let replaced = sealer
            .seal(
                SecretPurpose::KeyPrivate.owner(key.as_uuid()),
                SecretPurpose::KeyPrivate,
                b"replaced",
            )
            .unwrap();
        rows::insert(&db, &replaced, Timestamp::now())
            .await
            .unwrap();
        // Its owner is gone.
        let orphan = seal(&sealer, client_credential(Uuid::new_v4()), b"orphan");
        rows::insert(&db, &orphan, Timestamp::now()).await.unwrap();

        assert_eq!(repository.count_unowned().await.unwrap(), 2);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_maintenance_moves_secrets_off_a_retired_key() {
    use identity_application::secret::{KekState, SecretMaintenance};
    use identity_domain::key::KeyRepository;
    use identity_infrastructure::database::repository::key::PgKeyRepository;

    isolated(|db| async move {
        let old = sealer("v1", &[("v1", 0x11)]);
        let (key, data) = stored_key(&db, &old).await;
        let encoded = [("v1", 0x11_u8), ("v2", 0x22)]
            .iter()
            .map(|(id, byte)| {
                (
                    kid(id),
                    Zeroizing::new(STANDARD.encode([*byte; 32]).into_bytes()),
                )
            })
            .collect();
        let retiring = secret_sealer(
            StaticKeyEncryptionKeyRing::new(kid("v2"), encoded)
                .unwrap()
                .with_retired(vec![kid("v1")])
                .unwrap(),
        );
        let maintenance =
            SecretMaintenance::new(Arc::new(PgSecretRepository::new(db.clone())), retiring);

        let outcome = maintenance.rewrap_retired(10, 10).await.unwrap();
        assert_eq!((outcome.rewrapped, outcome.complete), (1, true));

        // Only the new key opens it now, still as the key's own secret.
        let stored = PgKeyRepository::new(db.clone())
            .find_by_oid(key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            sealer("v2", &[("v2", 0x22)])
                .open_record(key.as_uuid(), stored.clone())
                .unwrap()
                .data,
            data
        );
        assert!(old.open_record(key.as_uuid(), stored).is_err());

        let status = maintenance.status().await.unwrap();
        let keys: Vec<_> = status
            .keys
            .iter()
            .map(|key| (key.kid.as_str(), key.state, key.secrets))
            .collect();
        assert_eq!(
            keys,
            [("v1", KekState::Retired, 0), ("v2", KekState::Active, 1)]
        );
        assert_eq!(status.unowned, 0);
    })
    .await;
}

fn target_plaintext(sealer: &SecretSealer, sealed: &SealedSecret) -> Vec<u8> {
    sealer
        .open(&expect(sealed), sealed)
        .unwrap()
        .expose()
        .to_vec()
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_malformed_secret_rows_are_reported_not_skipped() {
    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgSecretRepository::new(db.clone());
        let intact = seal(&sealer, client_credential(Uuid::new_v4()), b"intact");
        let damaged = seal(&sealer, client_credential(Uuid::new_v4()), b"damaged");
        rows::insert(&db, &intact, Timestamp::now()).await.unwrap();
        rows::insert(&db, &damaged, Timestamp::now()).await.unwrap();
        let damaged_oid = damaged.reference.as_uuid();
        sql(
            &db,
            &format!("UPDATE secret SET nonce = '\\x0102'::bytea WHERE oid = '{damaged_oid}'"),
        )
        .await;

        assert!(matches!(
            repository.find_many(&[intact.reference, damaged.reference]).await,
            Err(SecretRepositoryError::Malformed(reference)) if reference == damaged.reference
        ));
        assert!(matches!(
            repository.list_wrapped_with(&[kid("v1")], None, 10).await,
            Err(SecretRepositoryError::Malformed(reference)) if reference == damaged.reference
        ));
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_a_stored_key_holds_only_a_reference_to_its_sealed_private_key() {
    use identity_domain::key::{
        AsymmetricKeyAlgorithm, KeyData, KeyOid, KeyRepository,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };
    use identity_infrastructure::{
        crypto::key::AsymmetricKeyGeneratorImpl,
        database::{
            entity::{key, secret},
            repository::key::PgKeyRepository,
        },
    };
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let generated = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm: AsymmetricKeyAlgorithm::Ed25519,
                signing: None,
            })
            .unwrap();
        let data = KeyData::Asymmetric(generated.clone());
        let oid = KeyOid::generate();
        let repository = PgKeyRepository::new(db.clone());
        repository
            .create(
                oid,
                &sealer.seal_record(oid.as_uuid(), data.clone()).unwrap(),
                None,
            )
            .await
            .unwrap();

        let row = key::Entity::find()
            .filter(key::Column::Oid.eq(oid.as_uuid()))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let reference = row.data["private_key"]["secret_ref"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .expect("the key row refers to its private key");
        assert_eq!(row.data["public_key"], generated.public_key.as_str());
        assert!(!row.data.to_string().contains("PRIVATE KEY"));

        let secret = secret::Entity::find()
            .filter(secret::Column::Oid.eq(reference))
            .one(&db)
            .await
            .unwrap()
            .expect("the private key is stored as a secret");
        assert_eq!(secret.owner_kind, "key");
        assert_eq!(secret.owner_oid, oid.as_uuid());
        assert_eq!(secret.purpose, "key_private");
        assert!(
            !secret
                .ciphertext
                .windows(b"PRIVATE KEY".len())
                .any(|window| window == b"PRIVATE KEY")
        );

        // Only the key encryption key it was sealed under opens it.
        let stored = repository.find_by_oid(oid).await.unwrap().unwrap();
        assert_eq!(
            sealer
                .open_record(oid.as_uuid(), stored.clone())
                .unwrap()
                .data,
            data
        );
        assert!(
            self::sealer("v2", &[("v2", 0x22)])
                .open_record(oid.as_uuid(), stored)
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_a_totp_seed_is_stored_sealed_and_deleted_with_its_credential() {
    use identity_domain::user::{
        Argon2Options, Argon2Password, Argon2Variant, Argon2Version, CredentialData,
        CredentialType, OtpAlgorithm, OtpCredentialData, Password, RecoveryCodeCredentialData,
        UserCredentialOid, UserOid, repository::UserCredentialRepository,
    };
    use identity_infrastructure::database::{
        entity::{secret, user_credential},
        repository::user::PgUserCredentialRepository,
    };
    use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};

    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let (_, user) = super::user(&db, "totp").await;
        let user = UserOid::from_uuid(user);
        let otp = OtpCredentialData {
            secret: "JBSWY3DPEHPK3PXP".to_owned(),
            digits: 6,
            period: 30,
            algorithm: OtpAlgorithm::Sha1,
            last_used_counter: Some(1),
        };
        let recovery = RecoveryCodeCredentialData {
            secret: Password::Argon2(Argon2Password {
                hash: "recovery".to_owned(),
                salt: "salt".to_owned(),
                options: Argon2Options {
                    variant: Argon2Variant::Argon2id,
                    version: Argon2Version::Argon2013,
                    time_cost: 1,
                    memory_cost: 8,
                    parallelism: 1,
                },
            }),
        };
        let credential = UserCredentialOid::generate();
        let repository = PgUserCredentialRepository::new(db.clone());
        assert!(
            repository
                .enable_totp_if_disabled(
                    user,
                    credential,
                    sealer
                        .seal_record(credential.as_uuid(), otp.clone())
                        .unwrap(),
                    vec![recovery],
                    None,
                )
                .await
                .unwrap()
        );

        assert_eq!(
            PgSecretRepository::new(db.clone())
                .count_unowned()
                .await
                .unwrap(),
            0
        );
        // The credential keeps a reference; the seed is sealed apart, for it.
        let row = user_credential::Entity::find()
            .filter(user_credential::Column::Oid.eq(credential.as_uuid()))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(!row.data.to_string().contains(&otp.secret));
        let reference = row.data["secret"]["secret_ref"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            .expect("the credential refers to its seed");
        let stored_seed = secret::Entity::find()
            .filter(secret::Column::Oid.eq(reference))
            .one(&db)
            .await
            .unwrap()
            .expect("the seed is stored as a secret");
        assert_eq!(stored_seed.owner_kind, "user_credential");
        assert_eq!(stored_seed.owner_oid, credential.as_uuid());
        assert_eq!(stored_seed.purpose, "otp_seed");

        // Read back, it opens to the seed for this credential only.
        let [found] = repository
            .find_by_user_oid_and_type(user, CredentialType::Otp)
            .await
            .unwrap()
            .try_into()
            .expect("one authenticator");
        let CredentialData::Otp(stored) = found.data else {
            panic!("a TOTP credential")
        };
        assert_eq!(
            sealer
                .open_record(credential.as_uuid(), stored.clone())
                .unwrap(),
            otp
        );
        assert!(sealer.open_record(Uuid::new_v4(), stored.clone()).is_err());

        // A code verified with another seed is not consumed.
        assert!(
            !repository
                .consume_totp_counter(credential, SecretRef::generate(), 5)
                .await
                .unwrap()
        );
        assert!(
            repository
                .consume_totp_counter(credential, stored.secret.reference, 5)
                .await
                .unwrap()
        );

        // Disabling TOTP deletes the seed with the credential.
        assert!(repository.disable_totp(user).await.unwrap());
        let left = secret::Entity::find()
            .filter(secret::Column::OwnerOid.eq(credential.as_uuid()))
            .count(&db)
            .await
            .unwrap();
        assert_eq!(left, 0);
    })
    .await;
}

/// A dynamically registered client with only the given credentials.
fn dynamic_registration(
    oid: identity_domain::client::ClientOid,
    credentials: Vec<identity_domain::client::RegistrationCredential>,
) -> identity_domain::client::OpenIdConnectClientRegistration {
    use identity_domain::client::{
        Client, ClientProtocol, OpenIdConnectClientMetadata, OpenIdConnectClientRegistration,
    };
    OpenIdConnectClientRegistration {
        client: Client {
            oid,
            protocol: ClientProtocol::OpenIdConnect,
            name: "Sealed Secret Client".into(),
            names: vec![],
            descriptions: vec![],
            description: None,
            built_in: false,
            enabled: true,
            version: Uuid::new_v4(),
            created_at: Timestamp::now(),
            updated_at: None,
        },
        metadata: OpenIdConnectClientMetadata::default(),
        platforms: vec![],
        assigned_scopes: vec![],
        credentials,
        registration_access_token: "registration-token".into(),
    }
}

fn new_secret(
    sealer: &SecretSealer,
    plaintext: &str,
) -> identity_domain::client::RegistrationCredential {
    use identity_domain::client::{
        ClientCredentialData, ClientCredentialOid, RegistrationCredential,
    };
    RegistrationCredential::New(Box::new(
        identity_application::client::credential::seal_credential(
            sealer,
            ClientCredentialOid::generate(),
            ClientCredentialData::ClientSecret {
                secret: plaintext.to_owned(),
            },
        )
        .unwrap(),
    ))
}

/// The client's active secrets, opened for the credential each is stored as.
async fn active_secrets(
    db: &sea_orm::DatabaseConnection,
    sealer: &SecretSealer,
    client: identity_domain::client::ClientOid,
) -> Vec<(Uuid, String)> {
    use identity_domain::client::{ClientCredentialRepository, ClientCredentialType};
    use identity_infrastructure::database::repository::client::PgClientCredentialRepository;
    identity_application::client::credential::open_client_secrets(
        sealer,
        PgClientCredentialRepository::new(db.clone())
            .find_active_by_client_oid_and_type(client, ClientCredentialType::ClientSecret)
            .await
            .unwrap(),
    )
    .into_iter()
    .map(|(summary, secret)| (summary.oid.as_uuid(), secret))
    .collect()
}

async fn stored_client_secrets(db: &sea_orm::DatabaseConnection) -> Vec<Uuid> {
    use identity_infrastructure::database::entity::secret;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
    secret::Entity::find()
        .filter(secret::Column::OwnerKind.eq("client_credential"))
        .filter(secret::Column::Purpose.eq("client_secret"))
        .order_by_asc(secret::Column::OwnerOid)
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.owner_oid)
        .collect()
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_a_client_secret_is_stored_sealed_kept_by_oid_and_deleted_with_its_client() {
    use identity_domain::client::{
        ClientCredentialOid, ClientOid, ClientRepository, ClientRepositoryError,
        RegistrationCredential,
    };
    use identity_infrastructure::database::{
        entity::client_openid_connect_credential, repository::client::PgClientRepository,
    };
    use sea_orm::EntityTrait;

    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgClientRepository::new(db.clone());
        let client = ClientOid::generate();
        repository
            .register(dynamic_registration(
                client,
                vec![new_secret(&sealer, "first-client-secret")],
            ))
            .await
            .unwrap();

        // The row keeps a reference and the hint; the secret is sealed for it.
        let [row] = client_openid_connect_credential::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .try_into()
            .expect("one credential");
        assert!(!row.data.to_string().contains("first-client-secret"));
        assert!(row.data["secret"]["secret_ref"].is_string());
        assert_eq!(row.hint, "cret");
        assert_eq!(stored_client_secrets(&db).await, vec![row.oid]);
        let first = row.oid;
        assert_eq!(
            active_secrets(&db, &sealer, client).await,
            vec![(first, "first-client-secret".to_owned())]
        );
        // Another key ring cannot open it, and that hides nothing else.
        assert!(
            active_secrets(&db, &self::sealer("v2", &[("v2", 0x22)]), client)
                .await
                .is_empty()
        );

        // A metadata update keeps the presented secret by its OID.
        repository
            .update_registration(
                dynamic_registration(
                    client,
                    vec![RegistrationCredential::Keep(
                        ClientCredentialOid::from_uuid(first),
                    )],
                ),
                "registration-token",
                Some(ClientCredentialOid::from_uuid(first)),
            )
            .await
            .unwrap();
        assert_eq!(
            active_secrets(&db, &sealer, client).await,
            vec![(first, "first-client-secret".to_owned())]
        );

        // A new secret replaces it; the replaced one and its secret are gone.
        repository
            .update_registration(
                dynamic_registration(client, vec![new_secret(&sealer, "second-client-secret")]),
                "registration-token",
                None,
            )
            .await
            .unwrap();
        let active = active_secrets(&db, &sealer, client).await;
        assert_eq!(active.len(), 1);
        assert_ne!(active[0].0, first);
        assert_eq!(active[0].1, "second-client-secret");
        assert_eq!(stored_client_secrets(&db).await, vec![active[0].0]);
        assert_eq!(
            PgSecretRepository::new(db.clone())
                .count_unowned()
                .await
                .unwrap(),
            0
        );

        // A secret that is gone can be neither presented nor kept.
        for (credentials, presented) in [
            (vec![], Some(ClientCredentialOid::from_uuid(first))),
            (
                vec![RegistrationCredential::Keep(
                    ClientCredentialOid::from_uuid(first),
                )],
                None,
            ),
        ] {
            let error = repository
                .update_registration(
                    dynamic_registration(client, credentials),
                    "registration-token",
                    presented,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    ClientRepositoryError::InvalidMetadataValue {
                        field: "client_secret",
                        ..
                    }
                ),
                "{error:?}"
            );
        }
        assert_eq!(active_secrets(&db, &sealer, client).await, active);

        // Deleting the client deletes its secrets.
        repository.delete_registration_by_oid(client).await.unwrap();
        assert!(stored_client_secrets(&db).await.is_empty());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_a_built_in_client_rotates_to_an_issued_sealed_secret() {
    use identity_domain::client::{
        ClientCredentialData, ClientCredentialOid, ClientOid, ClientRepository,
        LoginRotationPolicy, NewClientCredential,
    };
    use identity_infrastructure::database::repository::client::PgClientRepository;

    isolated(|db| async move {
        let sealer = sealer("v1", &[("v1", 0x11)]);
        let repository = PgClientRepository::new(db.clone());
        let client = ClientOid::generate();
        repository
            .register(dynamic_registration(
                client,
                vec![new_secret(&sealer, "current-login-secret")],
            ))
            .await
            .unwrap();
        sql(
            &db,
            &format!(
                "UPDATE client SET built_in=true WHERE oid='{}'",
                client.as_uuid()
            ),
        )
        .await;
        let current = stored_client_secrets(&db).await;

        let config = repository
            .login_runtime_config(client, Timestamp::now())
            .await
            .unwrap()
            .expect("the built-in client has an active secret");
        assert_eq!(config.credential_oid.as_uuid(), current[0]);
        assert_eq!(
            sealer
                .open_record(config.credential_oid.as_uuid(), config)
                .unwrap()
                .client_secret,
            "current-login-secret"
        );

        // A secret near its expiry rotates to the one issued for it.
        sql(
            &db,
            "UPDATE client_openid_connect_credential SET expires_at=now()+interval '1 day'",
        )
        .await;
        let issuing = Arc::clone(&sealer);
        let issue = move || {
            Ok::<NewClientCredential, _>(
                identity_application::client::credential::seal_credential(
                    &issuing,
                    ClientCredentialOid::generate(),
                    ClientCredentialData::ClientSecret {
                        secret: "rotated-login-secret".to_owned(),
                    },
                )
                .unwrap(),
            )
        };
        let rotated = repository
            .rotate_builtin_if_due(Timestamp::now(), &LoginRotationPolicy::default(), &issue)
            .await
            .unwrap();
        assert_eq!(rotated, 1);

        let config = repository
            .login_runtime_config(client, Timestamp::now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(config.generation, 2);
        assert_ne!(config.credential_oid.as_uuid(), current[0]);
        assert_eq!(
            sealer
                .open_record(config.credential_oid.as_uuid(), config)
                .unwrap()
                .client_secret,
            "rotated-login-secret"
        );
        // The retiring secret stays usable until it retires.
        assert_eq!(active_secrets(&db, &sealer, client).await.len(), 2);
    })
    .await;
}
