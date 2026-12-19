use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use async_trait::async_trait;
use domain::secret::{
    KekUsage, SealedSecret, SecretExpectation, SecretOwner, SecretOwnerKind, SecretPurpose,
    SecretRef,
};
use uuid::Uuid;

use super::*;
use crate::secret::testing::rotating_test_sealer;

/// Secrets in memory. A reference in `vanishing` is deleted by its owner
/// just before the rewrap of it is stored.
#[derive(Default)]
struct Secrets {
    rows: Mutex<BTreeMap<Uuid, SealedSecret>>,
    vanishing: Mutex<BTreeSet<Uuid>>,
    unowned: u64,
}

impl Secrets {
    fn insert(&self, sealed: SealedSecret) {
        self.rows
            .lock()
            .unwrap()
            .insert(sealed.reference.as_uuid(), sealed);
    }

    fn get(&self, reference: SecretRef) -> Option<SealedSecret> {
        self.rows.lock().unwrap().get(&reference.as_uuid()).cloned()
    }
}

#[async_trait]
impl SecretRepository for Secrets {
    async fn find_many(
        &self,
        references: &[SecretRef],
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError> {
        Ok(references.iter().filter_map(|r| self.get(*r)).collect())
    }

    async fn list_wrapped_with(
        &self,
        kids: &[KekId],
        after: Option<SecretRef>,
        limit: u64,
    ) -> Result<Vec<SealedSecret>, SecretRepositoryError> {
        Ok(self
            .rows
            .lock()
            .unwrap()
            .values()
            .filter(|sealed| kids.contains(&sealed.kid))
            .filter(|sealed| after.is_none_or(|after| sealed.reference.as_uuid() > after.as_uuid()))
            .take(usize::try_from(limit).unwrap())
            .cloned()
            .collect())
    }

    async fn replace_wrapping(
        &self,
        previous: &SealedSecret,
        rewrapped: &SealedSecret,
    ) -> Result<bool, SecretRepositoryError> {
        let key = previous.reference.as_uuid();
        let mut rows = self.rows.lock().unwrap();
        if self.vanishing.lock().unwrap().remove(&key) {
            rows.remove(&key);
        }
        match rows.get_mut(&key) {
            Some(stored) if stored == previous => {
                *stored = rewrapped.clone();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn kek_usage(&self) -> Result<Vec<KekUsage>, SecretRepositoryError> {
        let mut usage = BTreeMap::<KekId, u64>::new();
        for sealed in self.rows.lock().unwrap().values() {
            *usage.entry(sealed.kid.clone()).or_default() += 1;
        }
        Ok(usage
            .into_iter()
            .map(|(kid, secrets)| KekUsage { kid, secrets })
            .collect())
    }

    async fn count_unowned(&self) -> Result<u64, SecretRepositoryError> {
        Ok(self.unowned)
    }
}

fn kid(value: &str) -> KekId {
    KekId::new(value).unwrap()
}

fn seal(sealer: &SecretSealer, plaintext: &[u8]) -> SealedSecret {
    sealer
        .seal(
            SecretOwner::new(SecretOwnerKind::ClientCredential, Uuid::new_v4()),
            SecretPurpose::ClientSecret,
            plaintext,
        )
        .unwrap()
}

fn expect(sealed: &SealedSecret) -> SecretExpectation {
    SecretExpectation::new(sealed.reference, sealed.owner, sealed.purpose)
}

#[tokio::test]
async fn retired_secrets_move_to_the_active_key_and_the_rest_stay() {
    let old = rotating_test_sealer("v1", &[], &[]);
    let other = rotating_test_sealer("v0", &[], &[]);
    let rotated = rotating_test_sealer("v2", &["v0", "v1"], &["v1"]);
    let secrets = Arc::new(Secrets::default());
    let mut retired = Vec::new();
    for index in 0..5_u8 {
        let sealed = seal(&old, &[index]);
        secrets.insert(sealed.clone());
        retired.push((sealed, vec![index]));
    }
    // Held but not retired: left alone.
    let kept = seal(&other, b"kept");
    secrets.insert(kept.clone());
    // Under a retired key but unreadable: reported and left as it was.
    let mut damaged = seal(&old, b"damaged");
    damaged.wrapped_dek[0] ^= 1;
    secrets.insert(damaged.clone());
    // Deleted by its owner while the job runs.
    let vanishing = retired.pop().unwrap().0;
    secrets
        .vanishing
        .lock()
        .unwrap()
        .insert(vanishing.reference.as_uuid());

    let maintenance = SecretMaintenance::new(secrets.clone(), rotated.clone());
    let outcome = maintenance.rewrap_retired(2, 10).await.unwrap();

    assert_eq!(
        outcome,
        RewrapOutcome {
            rewrapped: 4,
            changed: 1,
            failed: 1,
            complete: true,
        }
    );
    for (sealed, plaintext) in &retired {
        let stored = secrets.get(sealed.reference).unwrap();
        assert_eq!(stored.kid, kid("v2"));
        assert_eq!(
            rotated.open(&expect(sealed), &stored).unwrap().expose(),
            plaintext
        );
    }
    assert!(secrets.get(vanishing.reference).is_none());
    assert_eq!(secrets.get(kept.reference).unwrap(), kept);
    assert_eq!(secrets.get(damaged.reference).unwrap(), damaged);
}

#[tokio::test]
async fn a_run_stops_after_its_batches_and_the_next_continues() {
    let old = rotating_test_sealer("v1", &[], &[]);
    let rotated = rotating_test_sealer("v2", &["v1"], &["v1"]);
    let secrets = Arc::new(Secrets::default());
    for index in 0..5_u8 {
        secrets.insert(seal(&old, &[index]));
    }
    let maintenance = SecretMaintenance::new(secrets.clone(), rotated);

    let first = maintenance.rewrap_retired(2, 1).await.unwrap();
    assert_eq!((first.rewrapped, first.complete), (2, false));
    let second = maintenance.rewrap_retired(2, 10).await.unwrap();
    assert_eq!((second.rewrapped, second.complete), (3, true));
    let idle = maintenance.rewrap_retired(2, 10).await.unwrap();
    assert_eq!(
        idle,
        RewrapOutcome {
            complete: true,
            ..RewrapOutcome::default()
        }
    );
}

#[tokio::test]
async fn without_retired_keys_nothing_is_rewrapped() {
    let old = rotating_test_sealer("v1", &[], &[]);
    let secrets = Arc::new(Secrets::default());
    let sealed = seal(&old, b"one");
    secrets.insert(sealed.clone());
    // An instance not yet told to retire v1 leaves its secrets alone, even
    // with another key active.
    let maintenance =
        SecretMaintenance::new(secrets.clone(), rotating_test_sealer("v2", &["v1"], &[]));
    let outcome = maintenance.rewrap_retired(10, 10).await.unwrap();
    assert_eq!(outcome.rewrapped, 0);
    assert_eq!(secrets.get(sealed.reference).unwrap(), sealed);
}

#[tokio::test]
async fn status_names_each_key_with_its_state_and_count() {
    let secrets = Arc::new(Secrets {
        unowned: 2,
        ..Secrets::default()
    });
    secrets.insert(seal(&rotating_test_sealer("v1", &[], &[]), b"a"));
    secrets.insert(seal(&rotating_test_sealer("v0", &[], &[]), b"b"));
    secrets.insert(seal(&rotating_test_sealer("gone", &[], &[]), b"c"));
    let maintenance =
        SecretMaintenance::new(secrets, rotating_test_sealer("v2", &["v0", "v1"], &["v1"]));

    let status = maintenance.status().await.unwrap();
    let states: Vec<_> = status
        .keys
        .iter()
        .map(|key| (key.kid.as_str(), key.state, key.secrets))
        .collect();
    assert_eq!(
        states,
        [
            ("gone", KekState::Unavailable, 1),
            ("v0", KekState::Held, 1),
            ("v1", KekState::Retired, 1),
            ("v2", KekState::Active, 0),
        ]
    );
    assert_eq!(status.unowned, 2);
}
