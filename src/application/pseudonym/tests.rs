use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        ActorContext, HumanAuthenticationContext, ManagementAuthorizationError, ManagementScope,
        RequestId,
    },
    client::ClientOid,
    key::{
        DataProtectionKeyRing, KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial,
        SymmetricKeyAlgorithm,
    },
    pseudonym::{
        PseudonymGeneration, PseudonymKeyRing, PseudonymRepository, PseudonymRepositoryError,
        PseudonymSubject, PseudonymSubjectKind,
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

#[derive(Default)]
struct Audit {
    refuses: bool,
    recorded: Mutex<Vec<PseudonymSubject>>,
}

#[async_trait]
impl PseudonymRepository for Audit {
    async fn record_generation(
        &self,
        generation: PseudonymGeneration,
    ) -> Result<(), PseudonymRepositoryError> {
        if self.refuses {
            return Err(PseudonymRepositoryError::Authorization(
                ManagementAuthorizationError::NoCurrentGrant,
            ));
        }
        self.recorded.lock().unwrap().push(generation.subject);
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

fn service(audit: &Arc<Audit>, keys: Vec<KeyWithMaterial>) -> PseudonymService {
    PseudonymService::new(PseudonymServiceDependencies {
        repository: Arc::clone(audit) as Arc<dyn PseudonymRepository>,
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

#[tokio::test]
async fn generates_session_pseudonyms_under_each_retained_key() {
    let audit = Arc::new(Audit::default());
    let retired = key(SignedDuration::from_hours(48), false);
    let current = key(SignedDuration::from_hours(1), false);
    let revoked = key(SignedDuration::from_hours(72), true);
    let service = service(&audit, vec![retired.clone(), current.clone(), revoked]);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::Session,
        oid: Uuid::new_v4(),
    };

    let generated = service.generate(&authority(), subject, None).await.unwrap();
    assert_eq!(
        generated
            .iter()
            .map(|entry| (
                entry.pseudonym.key_oid,
                entry.current,
                entry.pseudonym.purpose
            ))
            .collect::<Vec<_>>(),
        [
            (current.descriptor.oid, true, PseudonymSubjectKind::Session),
            (retired.descriptor.oid, false, PseudonymSubjectKind::Session),
        ],
    );
    assert_eq!(*audit.recorded.lock().unwrap(), [subject]);
}

#[tokio::test]
async fn generation_requires_a_retained_key() {
    let audit = Arc::new(Audit::default());
    let service = service(&audit, vec![key(SignedDuration::ZERO, true)]);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::User,
        oid: Uuid::new_v4(),
    };
    let error = service
        .generate(&authority(), subject, None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), 29021);
    assert!(audit.recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn no_pseudonyms_are_disclosed_when_the_audit_cannot_be_recorded() {
    let audit = Arc::new(Audit {
        refuses: true,
        ..Default::default()
    });
    let service = service(&audit, vec![key(SignedDuration::ZERO, false)]);
    let subject = PseudonymSubject {
        kind: PseudonymSubjectKind::User,
        oid: Uuid::new_v4(),
    };
    assert!(service.generate(&authority(), subject, None).await.is_err());
    assert!(audit.recorded.lock().unwrap().is_empty());
}
