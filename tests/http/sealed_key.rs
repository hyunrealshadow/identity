//! Key rows as a mocked database returns them: the key refers to its secret,
//! which is sealed under the key encryption keys the instance under test
//! holds.

use std::sync::Arc;

use application::{key::sealing::seal_key_data, secret::SecretSealer};
use identity_domain::key::{KeyData, KeyOid, SymmetricKeyAlgorithm, SymmetricKeyData};
use infrastructure::database::entity::{key, secret};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

/// A data protection key and the secret row it refers to.
pub(crate) struct SealedKeyRows {
    pub key: key::Model,
    pub secret: secret::Model,
}

/// A live data protection key with the standard base64 `material`.
pub(crate) fn sealed_symmetric_key(
    sealer: &Arc<SecretSealer>,
    id: i32,
    oid: Uuid,
    material: String,
    now: Timestamp,
) -> SealedKeyRows {
    let key_oid = KeyOid::from_uuid(oid);
    let sealed = seal_key_data(
        sealer,
        key_oid,
        KeyData::Symmetric(SymmetricKeyData {
            key: material,
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        }),
    )
    .unwrap();
    let sealed = sealed.secret().clone();
    SealedKeyRows {
        key: key::Model {
            id,
            oid,
            r#type: "symmetric".to_owned(),
            data: serde_json::json!({
                "key": { "secret_ref": sealed.reference.as_uuid() },
                "algorithm": "x_cha_cha20_poly1305",
            }),
            expires_at: (now + SignedDuration::from_hours(1)).into(),
            revoked_at: None,
            rotated_from_oid: None,
            rotated_at: None,
            created_at: now.into(),
            updated_at: None,
        },
        secret: secret::Model {
            id: i64::from(id),
            oid: sealed.reference.as_uuid(),
            owner_kind: sealed.owner.kind.as_ref().to_owned(),
            owner_oid: sealed.owner.oid,
            purpose: sealed.purpose.as_ref().to_owned(),
            scheme: sealed.scheme.as_ref().to_owned(),
            kid: sealed.kid.as_str().to_owned(),
            wrapped_dek: sealed.wrapped_dek.clone(),
            dek_nonce: sealed.dek_nonce.to_vec(),
            nonce: sealed.nonce.to_vec(),
            ciphertext: sealed.ciphertext.clone(),
            created_at: now.into(),
            updated_at: now.into(),
        },
    }
}
