use identity_domain::key::{
    KeyData, KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial,
    material::{AsymmetricKeyData, SymmetricKeyAlgorithm, SymmetricKeyData},
};
use jiff::Timestamp;

use super::{TestSigningAlgorithmDetector, generate_ec_p256_pem, generate_rsa_pem};
use crate::openid_connect::provider::signing::detect_id_token_signing_algorithms;

fn make_asymmetric_key(private_key_pem: String) -> KeyWithMaterial {
    KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::generate(),
            key_type: KeyType::Asymmetric,
            key_use: KeyUse::Signing,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: false,
            rotated_from: None,
            created_at: Timestamp::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            updated_at: None,
        },
        data: KeyData::Asymmetric(AsymmetricKeyData {
            public_key: private_key_pem.clone(),
            private_key: private_key_pem,
            certificate: None,
        }),
    }
}

fn make_symmetric_key() -> KeyWithMaterial {
    KeyWithMaterial {
        descriptor: KeyDescriptor {
            oid: KeyOid::generate(),
            key_type: KeyType::Symmetric,
            key_use: KeyUse::DataProtection,
            algorithms: vec![],
            key_ids: vec![],
            has_certificate: false,
            rotated_from: None,
            created_at: Timestamp::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            updated_at: None,
        },
        data: KeyData::Symmetric(SymmetricKeyData {
            key: "dummy".to_owned(),
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        }),
    }
}

// The detector is a test fake; these tests cover only the aggregation rules.
#[test]
fn symmetric_keys_are_ignored_and_shared_algorithms_are_listed_once() {
    let algos = detect_id_token_signing_algorithms(
        &[
            make_symmetric_key(),
            make_asymmetric_key(generate_ec_p256_pem()),
            make_asymmetric_key(generate_rsa_pem()),
            make_asymmetric_key(generate_rsa_pem()),
        ],
        &TestSigningAlgorithmDetector,
    );

    assert_eq!(
        algos,
        vec![
            "ES256".parse().unwrap(),
            "RS256".parse().unwrap(),
            "RS384".parse().unwrap(),
            "RS512".parse().unwrap(),
        ]
    );
}
