use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        ActorContext, HumanAuthenticationContext, ManagementAuthorizationError, ManagementScope,
        RequestId,
    },
    client::ClientOid,
    global_id::{GlobalId, kind},
    key::{
        DataProtectionKeyRing, KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial,
        SymmetricKeyAlgorithm,
    },
    pseudonym::{
        PseudonymConversion, PseudonymConversionKind, PseudonymKeyRing, PseudonymRepository,
        PseudonymRepositoryError, PseudonymSubject, PseudonymSubjectKind,
    },
    user::UserOid,
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::{PseudonymService, PseudonymServiceDependencies};
use crate::{
    authorization::ManagementAuthority,
    error::AppError,
    key::{
        runtime::{RuntimeKeyRing, RuntimeKeyRingProvider},
        symmetric::generate_symmetric_key,
    },
};

/// Serves `users` and `sessions` in small pages, whatever the caller asks for.
#[derive(Default)]
struct Subjects {
    users: Vec<Uuid>,
    sessions: Vec<Uuid>,
    refuses: bool,
    recorded: Mutex<Vec<(PseudonymConversionKind, PseudonymSubject)>>,
}

#[async_trait]
impl PseudonymRepository for Subjects {
    async fn list_subject_oids(
        &self,
        kind: PseudonymSubjectKind,
        after: Option<Uuid>,
        limit: u64,
    ) -> Result<Vec<Uuid>, PseudonymRepositoryError> {
        let mut oids = match kind {
            PseudonymSubjectKind::User => self.users.clone(),
            PseudonymSubjectKind::Session => self.sessions.clone(),
        };
        oids.sort();
        Ok(oids
            .into_iter()
            .filter(|oid| after.is_none_or(|after| *oid > after))
            .take(usize::try_from(limit).unwrap().min(2))
            .collect())
    }

    async fn record_conversion(
        &self,
        conversion: PseudonymConversion,
    ) -> Result<(), PseudonymRepositoryError> {
        if self.refuses {
            return Err(PseudonymRepositoryError::Authorization(
                ManagementAuthorizationError::NoCurrentGrant,
            ));
        }
        self.recorded
            .lock()
            .unwrap()
            .push((conversion.kind, conversion.subject));
        Ok(())
    }
}

struct Ring(Arc<RuntimeKeyRing>);

#[async_trait]
impl RuntimeKeyRingProvider for Ring {
    fn current_value(&self) -> Arc<RuntimeKeyRing> {
        Arc::clone(&self.0)
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        Ok(())
    }
}

fn key(age: SignedDuration, revoked: bool) -> KeyWithMaterial {
    let created_at = Timestamp::now() - age;
    KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::generate(),
            key_type: KeyType::Symmetric,
            key_use: KeyUse::Pseudonymization,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: false,
            rotated_from: None,
            created_at,
            expires_at: None,
            rotated_at: None,
            revoked_at: revoked.then(Timestamp::now),
            updated_at: None,
        },
        data: generate_symmetric_key(SymmetricKeyAlgorithm::HmacSha256),
    }
}

fn service(subjects: &Arc<Subjects>, keys: Vec<KeyWithMaterial>) -> PseudonymService {
    PseudonymService::new(PseudonymServiceDependencies {
        repository: Arc::clone(subjects) as Arc<dyn PseudonymRepository>,
        runtime_key_ring: Arc::new(Ring(Arc::new(
            RuntimeKeyRing::new(DataProtectionKeyRing::new(vec![]), None)
                .with_pseudonymization(PseudonymKeyRing::new(keys)),
        ))),
    })
}

fn authority() -> ManagementAuthority {
    ManagementAuthority::new(
        ActorContext::for_user(
            UserOid::generate(),
            HumanAuthenticationContext::aal2(Some(Timestamp::now())),
            RequestId::new("pseudonym-test").unwrap(),
            None,
        ),
        [ManagementScope::PseudonymsConvert].into_iter().collect(),
        ClientOid::generate(),
    )
}

fn oids(count: usize) -> Vec<Uuid> {
    (0..count).map(|_| Uuid::new_v4()).collect()
}

#[tokio::test]
async fn every_pseudonym_of_a_session_resolves_back_to_it() {
    let sessions = oids(5);
    let target = *sessions.iter().max().unwrap();
    let subjects = Arc::new(Subjects {
        // The same UUID as a user must not be mistaken for the session.
        users: vec![target],
        sessions,
        ..Default::default()
    });
    let retired = key(SignedDuration::from_hours(48), false);
    let current = key(SignedDuration::from_hours(1), false);
    let service = service(&subjects, vec![retired.clone(), current.clone()]);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::Session,
        oid: target,
    };

    let generated = service.generate(&authority(), subject, None).await.unwrap();
    assert_eq!(
        generated
            .iter()
            .map(|entry| (entry.pseudonym.key_oid, entry.current))
            .collect::<Vec<_>>(),
        [
            (current.descriptor.oid, true),
            (retired.descriptor.oid, false)
        ]
    );
    for entry in generated {
        let resolved = service
            .resolve(&authority(), &format!(" {} ", entry.pseudonym), None)
            .await
            .unwrap();
        assert_eq!(resolved.key_oid, entry.pseudonym.key_oid);
        assert_eq!(resolved.subject, Some(subject));
    }
    assert_eq!(
        *subjects.recorded.lock().unwrap(),
        [
            (PseudonymConversionKind::Generate, subject),
            (PseudonymConversionKind::Resolve, subject),
            (PseudonymConversionKind::Resolve, subject),
        ]
    );
}

#[tokio::test]
async fn a_pseudonym_without_an_existing_subject_discloses_and_records_nothing() {
    let subjects = Arc::new(Subjects {
        users: oids(3),
        ..Default::default()
    });
    let service = service(&subjects, vec![key(SignedDuration::ZERO, false)]);
    let deleted = PseudonymSubject {
        kind: PseudonymSubjectKind::User,
        oid: Uuid::new_v4(),
    };
    let generated = service.generate(&authority(), deleted, None).await.unwrap();
    subjects.recorded.lock().unwrap().clear();

    let resolved = service
        .resolve(&authority(), &generated[0].pseudonym.to_string(), None)
        .await
        .unwrap();

    assert_eq!(resolved.kind, PseudonymSubjectKind::User);
    assert_eq!(resolved.subject, None);
    assert!(subjects.recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_revoked_key_no_longer_converts() {
    let users = oids(1);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::User,
        oid: users[0],
    };
    let subjects = Arc::new(Subjects {
        users,
        ..Default::default()
    });
    let mut key = key(SignedDuration::ZERO, false);
    let before = service(&subjects, vec![key.clone()])
        .generate(&authority(), subject, None)
        .await
        .unwrap();
    key.descriptor.revoked_at = Some(Timestamp::now());
    let service = service(&subjects, vec![key]);

    let error = service
        .resolve(&authority(), &before[0].pseudonym.to_string(), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 29021);
    let error = service
        .generate(&authority(), subject, None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 29021);
}

#[tokio::test]
async fn nothing_is_disclosed_when_the_conversion_cannot_be_recorded() {
    let users = oids(1);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::User,
        oid: users[0],
    };
    let keys = vec![key(SignedDuration::ZERO, false)];
    let allowed = Arc::new(Subjects::default());
    let pseudonym = service(&allowed, keys.clone())
        .generate(&authority(), subject, None)
        .await
        .unwrap()[0]
        .pseudonym
        .to_string();
    let refusing = Arc::new(Subjects {
        users,
        refuses: true,
        ..Default::default()
    });
    let service = service(&refusing, keys);

    assert!(service.generate(&authority(), subject, None).await.is_err());
    assert!(
        service
            .resolve(&authority(), &pseudonym, None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn text_that_is_no_pseudonym_is_an_invalid_field() {
    let subjects = Arc::new(Subjects::default());
    let service = service(&subjects, vec![key(SignedDuration::ZERO, false)]);
    let user = GlobalId::<kind::User>::generate().encode();
    for value in ["", "[REDACTED]", user.as_str()] {
        let error = service
            .resolve(&authority(), value, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), 29020, "{value}");
    }
}
