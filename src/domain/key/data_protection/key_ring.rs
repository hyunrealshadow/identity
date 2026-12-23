use std::cmp::Reverse;

use jiff::Timestamp;

use crate::key::{KeyOid, KeyUse, KeyWithMaterial};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataProtectionKeyRing {
    keys: Vec<KeyWithMaterial>,
}

impl DataProtectionKeyRing {
    pub fn new(mut keys: Vec<KeyWithMaterial>) -> Self {
        keys.sort_by_key(|key| Reverse(key.descriptor.created_at));
        Self { keys }
    }

    pub fn encrypting_key(&self, now: Timestamp) -> Option<&KeyWithMaterial> {
        self.keys.iter().find(|k| Self::is_active(k, now))
    }

    pub fn decrypting_key(&self, key_id: &KeyOid) -> Option<&KeyWithMaterial> {
        self.keys.iter().find(|k| &k.descriptor.oid == key_id)
    }

    fn is_active(key: &KeyWithMaterial, now: Timestamp) -> bool {
        key.descriptor.key_use == KeyUse::DataProtection
            && key.descriptor.revoked_at.is_none()
            && key.descriptor.expires_at.is_none_or(|exp| exp > now)
    }

    pub fn keys(&self) -> &[KeyWithMaterial] {
        &self.keys
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use crate::key::{
        KeyData, KeyDescriptor, KeyType, SymmetricKeyAlgorithm, material::SymmetricKeyData,
    };

    use super::*;

    fn make_key(
        created: Timestamp,
        expires: Option<Timestamp>,
        revoked: Option<Timestamp>,
    ) -> KeyWithMaterial {
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Symmetric,
                key_use: KeyUse::DataProtection,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at: created,
                expires_at: expires,
                rotated_at: None,
                revoked_at: revoked,
                updated_at: None,
            },
            data: KeyData::Symmetric(SymmetricKeyData {
                key: "test".to_owned(),
                algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
            }),
        }
    }

    #[test]
    fn encrypting_key_returns_newest_active() {
        let now = Timestamp::now();
        let old = make_key(
            now - SignedDuration::from_hours(1),
            Some(now + SignedDuration::from_hours(2)),
            None,
        );
        let new = make_key(now, Some(now + SignedDuration::from_hours(3)), None);
        let ring = DataProtectionKeyRing::new(vec![old, new.clone()]);
        assert_eq!(
            ring.encrypting_key(now).unwrap().descriptor.oid,
            new.descriptor.oid
        );
    }

    #[test]
    fn encrypting_key_skips_expired() {
        let now = Timestamp::now();
        let expired = make_key(
            now - SignedDuration::from_hours(2),
            Some(now - SignedDuration::from_hours(1)),
            None,
        );
        let active = make_key(
            now - SignedDuration::from_hours(1),
            Some(now + SignedDuration::from_hours(1)),
            None,
        );
        let ring = DataProtectionKeyRing::new(vec![expired, active.clone()]);
        assert_eq!(
            ring.encrypting_key(now).unwrap().descriptor.oid,
            active.descriptor.oid
        );
    }

    #[test]
    fn encrypting_key_skips_revoked() {
        let now = Timestamp::now();
        let revoked = make_key(
            now - SignedDuration::from_hours(1),
            Some(now + SignedDuration::from_hours(1)),
            Some(now),
        );
        let active = make_key(now, Some(now + SignedDuration::from_hours(2)), None);
        let ring = DataProtectionKeyRing::new(vec![revoked, active.clone()]);
        assert_eq!(
            ring.encrypting_key(now).unwrap().descriptor.oid,
            active.descriptor.oid
        );
    }

    #[test]
    fn encrypting_key_returns_none_when_empty() {
        let now = Timestamp::now();
        let ring = DataProtectionKeyRing::new(vec![]);
        assert!(ring.encrypting_key(now).is_none());
    }

    #[test]
    fn decrypting_key_finds_by_oid() {
        let now = Timestamp::now();
        let key = make_key(now, Some(now + SignedDuration::from_hours(1)), None);
        let oid = key.descriptor.oid;
        let ring = DataProtectionKeyRing::new(vec![key]);
        assert_eq!(ring.decrypting_key(&oid).unwrap().descriptor.oid, oid);
    }

    #[test]
    fn decrypting_key_returns_none_for_missing() {
        let ring = DataProtectionKeyRing::new(vec![]);
        let fake_oid = KeyOid::generate();
        assert!(ring.decrypting_key(&fake_oid).is_none());
    }
}
