use base64::{Engine as _, engine::general_purpose::STANDARD};
use identity_application::{
    error::{AppError, codes::common},
    key::{
        asymmetric::KeyJwkGenerator,
        rotation::{GeneratedKeyMaterial, KeyRotationMaterialGenerator},
    },
    setting::{AppSettings, Setting},
};
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, JwaEncryptionAlgorithm, JwaSigningAlgorithm,
    JwkAlgorithm, KeyData, KeyUse, KeyWithMaterial, SymmetricKeyData,
    generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
};
use identity_domain::secret::Stored;
use jiff::Timestamp;
use rand::{RngExt, rng};

use super::{
    certificate::generate_self_signed_certificate,
    key::{
        AsymmetricKeyGeneratorImpl, generate_rsa_pss_key, infer_algorithm_from_public_key_pem,
        is_rsa_pss_public_key_pem, signing_algorithms_for_public_key_pem,
    },
    key_jwk::KeyJwkGeneratorImpl,
};

/// Generates the successor of a key. A signing key stored without a
/// certificate gets one for the instance's own domain.
#[derive(Default)]
pub struct KeyRotationMaterialGeneratorImpl {
    app: Setting<AppSettings>,
}

impl KeyRotationMaterialGeneratorImpl {
    #[must_use]
    pub fn new(app: Setting<AppSettings>) -> Self {
        Self { app }
    }
}

impl KeyRotationMaterialGenerator for KeyRotationMaterialGeneratorImpl {
    fn generate(
        &self,
        previous: &Stored<KeyWithMaterial>,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Result<GeneratedKeyMaterial, AppError> {
        match &previous.data {
            KeyData::Asymmetric(previous_data) => {
                let (algorithm, mut next) = generate_same_algorithm(&previous_data.public_key)?;
                if previous.descriptor.key_use == KeyUse::RequestEncryption {
                    // The successor decrypts what its predecessor published.
                    let encryption = published_encryption_algorithm(previous)
                        .ok_or_else(|| common::error::InternalError.into_error())?;
                    let jwk = KeyJwkGeneratorImpl
                        .generate_for_encryption(&next.private_key, encryption)?;
                    return Ok(GeneratedKeyMaterial {
                        data: KeyData::Asymmetric(next),
                        jwks: vec![jwk],
                    });
                }
                let domain = match &previous_data.certificate {
                    Some(certificate) => Some(certificate_domain(certificate)?),
                    None => self.app.current().domain.clone(),
                };
                if let Some(domain) = domain {
                    next.certificate = Some(
                        generate_self_signed_certificate(
                            &next.private_key,
                            &domain,
                            &algorithm,
                            not_before,
                            not_after,
                        )
                        .map_err(AppError::internal)?,
                    );
                }
                // The successor signs with what its predecessor published.
                let published = published_signing_algorithms(previous);
                let jwks = if published.is_empty() {
                    KeyJwkGeneratorImpl.generate(&next.private_key, next.certificate.as_deref())?
                } else {
                    KeyJwkGeneratorImpl.generate_for(
                        &next.private_key,
                        next.certificate.as_deref(),
                        &published,
                    )?
                };
                Ok(GeneratedKeyMaterial {
                    data: KeyData::Asymmetric(next),
                    jwks,
                })
            }
            KeyData::Symmetric(previous_data) => {
                let mut key_bytes = [0u8; 32];
                rng().fill(&mut key_bytes);
                Ok(GeneratedKeyMaterial {
                    data: KeyData::Symmetric(SymmetricKeyData {
                        key: STANDARD.encode(key_bytes),
                        algorithm: previous_data.algorithm,
                    }),
                    jwks: Vec::new(),
                })
            }
        }
    }
}

/// A new key of the predecessor's type, told from its public key so the
/// predecessor's private key is never needed. An RSA-PSS key keeps its hash.
fn generate_same_algorithm(
    previous_public_key: &str,
) -> Result<(AsymmetricKeyAlgorithm, AsymmetricKeyData), AppError> {
    let internal = || common::error::InternalError.into_error();
    let algorithm =
        infer_algorithm_from_public_key_pem(previous_public_key).ok_or_else(internal)?;
    if is_rsa_pss_public_key_pem(previous_public_key) {
        let signing = signing_algorithms_for_public_key_pem(previous_public_key)
            .into_iter()
            .find(|jwa| {
                matches!(
                    jwa,
                    JwaSigningAlgorithm::Ps256
                        | JwaSigningAlgorithm::Ps384
                        | JwaSigningAlgorithm::Ps512
                )
            })
            .ok_or_else(internal)?;
        let bits = algorithm.rsa_bits().ok_or_else(internal)?;
        let data =
            generate_rsa_pss_key(bits, signing).map_err(|error| internal().with_source(error))?;
        return Ok((algorithm, data));
    }
    let data = AsymmetricKeyGeneratorImpl
        .generate(&AsymmetricKeySpec {
            algorithm,
            signing: None,
        })
        .map_err(|error| internal().with_source(error))?;
    Ok((algorithm, data))
}

/// The signing algorithms a key publishes, as its descriptor lists them.
fn published_signing_algorithms(key: &Stored<KeyWithMaterial>) -> Vec<JwaSigningAlgorithm> {
    key.descriptor
        .algorithms
        .iter()
        .filter_map(|name| match name.parse::<JwkAlgorithm>() {
            Ok(JwkAlgorithm::Signing(algorithm)) => Some(algorithm),
            _ => None,
        })
        .collect()
}

fn published_encryption_algorithm(key: &Stored<KeyWithMaterial>) -> Option<JwaEncryptionAlgorithm> {
    key.descriptor
        .algorithms
        .iter()
        .find_map(|name| match name.parse::<JwkAlgorithm>() {
            Ok(JwkAlgorithm::Encryption(algorithm)) => Some(algorithm),
            _ => None,
        })
}

fn certificate_domain(certificate: &str) -> Result<String, AppError> {
    super::x509::extract_x509_cn(certificate).map_err(AppError::internal)
}

#[cfg(test)]
mod tests {
    use identity_application::{
        key::rotation::KeyRotationMaterialGenerator,
        setting::{AppSettings, Setting},
    };
    use identity_domain::key::{
        AsymmetricKeyAlgorithm, AsymmetricKeyData, JwkAlgorithm, KeyData, KeyDescriptor, KeyOid,
        KeyType, KeyUse, KeyWithMaterial, SymmetricKeyAlgorithm, SymmetricKeyData,
        generator::{AsymmetricKeyGenerator, AsymmetricKeySpec},
    };
    use jiff::Timestamp;
    use josekit::{
        jwk::{KeyPair, alg::rsapss::RsaPssKeyPair},
        util::HashAlgorithm,
    };

    use super::{KeyRotationMaterialGeneratorImpl, generate_same_algorithm};
    use crate::crypto::{
        certificate::generate_self_signed_certificate,
        key::{AsymmetricKeyGeneratorImpl, generate_all_jwks_for_key},
    };

    #[test]
    fn rotation_keeps_curve_and_reissues_certificate_for_new_key() {
        let algorithm = AsymmetricKeyAlgorithm::EcdsaP256;
        let mut previous = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm,
                signing: None,
            })
            .unwrap();
        let now = Timestamp::now();
        previous.certificate = Some(
            generate_self_signed_certificate(
                &previous.private_key,
                "https://id.unsvc.net/",
                &algorithm,
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap(),
        );
        let previous_public = previous.public_key.clone();
        let key = KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Asymmetric,
                key_use: KeyUse::Signing,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: true,
                rotated_from: None,
                created_at: Timestamp::now(),
                expires_at: None,
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: KeyData::Asymmetric(previous),
        };

        let material = KeyRotationMaterialGeneratorImpl::default()
            .generate(
                &crate::crypto::tests::stored(&key),
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap();
        let KeyData::Asymmetric(next) = material.data else {
            panic!("asymmetric key expected")
        };
        assert_ne!(next.public_key, previous_public);
        assert_eq!(material.jwks[0].algorithm.as_str(), "ES256");
        assert_eq!(
            crate::crypto::tests::key_tests::subject_alt_names(&next.certificate.unwrap()),
            ["id.unsvc.net"]
        );
    }

    #[test]
    fn rotation_issues_a_missing_certificate_to_signing_keys_only() {
        let generator = KeyRotationMaterialGeneratorImpl::new(Setting::fixed(AppSettings {
            domain: Some("id.unsvc.net".to_owned()),
            ..AppSettings::default()
        }));
        let now = Timestamp::now();
        for (algorithm, key_use, signs) in [
            (AsymmetricKeyAlgorithm::MlDsa65, KeyUse::Signing, true),
            (AsymmetricKeyAlgorithm::EcdsaP256, KeyUse::Signing, true),
            (
                AsymmetricKeyAlgorithm::MlKem768X25519,
                KeyUse::RequestEncryption,
                false,
            ),
            // The same curve signs or decrypts; the use decides which.
            (
                AsymmetricKeyAlgorithm::EcdsaP256,
                KeyUse::RequestEncryption,
                false,
            ),
            (
                AsymmetricKeyAlgorithm::X25519,
                KeyUse::RequestEncryption,
                false,
            ),
        ] {
            let previous = AsymmetricKeyGeneratorImpl
                .generate(&AsymmetricKeySpec {
                    algorithm,
                    signing: None,
                })
                .unwrap();
            assert!(previous.certificate.is_none());
            let key = KeyWithMaterial {
                descriptor: KeyDescriptor {
                    oid: KeyOid::generate(),
                    key_type: KeyType::Asymmetric,
                    key_use,
                    // A request encryption key publishes its one algorithm.
                    algorithms: if key_use == KeyUse::RequestEncryption {
                        vec![algorithm.encryption_algorithms()[0].as_str().to_owned()]
                    } else {
                        vec![]
                    },
                    key_ids: vec![],
                    has_certificate: false,
                    rotated_from: None,
                    created_at: now,
                    expires_at: None,
                    rotated_at: None,
                    revoked_at: None,
                    updated_at: None,
                },
                data: KeyData::Asymmetric(previous),
            };
            let material = generator
                .generate(
                    &crate::crypto::tests::stored(&key),
                    now,
                    now + jiff::SignedDuration::from_hours(24 * 90),
                )
                .unwrap();
            let KeyData::Asymmetric(next) = material.data else {
                panic!("asymmetric key expected")
            };
            assert_eq!(next.certificate.is_some(), signs, "{algorithm:?}");
            assert!(!material.jwks.is_empty());
            for jwk in &material.jwks {
                assert_eq!(
                    matches!(jwk.algorithm, JwkAlgorithm::Signing(_)),
                    signs,
                    "{algorithm:?} publishes {}",
                    jwk.algorithm
                );
            }
        }
    }

    #[test]
    fn rotation_keeps_rsa_pss_signing_algorithm() {
        for (hash, salt_length, expected) in [
            (HashAlgorithm::Sha256, 32, "PS256"),
            (HashAlgorithm::Sha384, 48, "PS384"),
            (HashAlgorithm::Sha512, 64, "PS512"),
        ] {
            let previous = RsaPssKeyPair::generate(2048, hash, hash, salt_length).unwrap();
            let public = String::from_utf8(previous.to_pem_public_key()).unwrap();
            let (algorithm, next) = generate_same_algorithm(&public).unwrap();
            assert_eq!(algorithm, AsymmetricKeyAlgorithm::Rsa2048);
            let jwks = generate_all_jwks_for_key(&next.private_key, None).unwrap();
            assert_eq!(jwks[0].0, expected);
        }
    }

    #[test]
    fn rotation_reissues_certificate_for_rsa_pss() {
        for (hash, salt_length) in [(HashAlgorithm::Sha384, 48), (HashAlgorithm::Sha512, 64)] {
            let previous = RsaPssKeyPair::generate(2048, hash, hash, salt_length).unwrap();
            let private_key = String::from_utf8(previous.to_pem_private_key()).unwrap();
            let now = Timestamp::now();
            let certificate = generate_self_signed_certificate(
                &private_key,
                "id.unsvc.net",
                &AsymmetricKeyAlgorithm::Rsa2048,
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap();
            let key = KeyWithMaterial {
                descriptor: KeyDescriptor {
                    oid: KeyOid::generate(),
                    key_type: KeyType::Asymmetric,
                    key_use: KeyUse::Signing,
                    algorithms: vec![],
                    key_ids: vec![],
                    has_certificate: true,
                    rotated_from: None,
                    created_at: Timestamp::now(),
                    expires_at: None,
                    rotated_at: None,
                    revoked_at: None,
                    updated_at: None,
                },
                data: KeyData::Asymmetric(AsymmetricKeyData {
                    private_key,
                    public_key: String::from_utf8(previous.to_pem_public_key()).unwrap(),
                    certificate: Some(certificate),
                }),
            };
            let rotated = KeyRotationMaterialGeneratorImpl::default()
                .generate(
                    &crate::crypto::tests::stored(&key),
                    now,
                    now + jiff::SignedDuration::from_hours(24 * 90),
                )
                .unwrap();
            let KeyData::Asymmetric(next) = rotated.data else {
                panic!("asymmetric key expected")
            };
            assert!(next.certificate.is_some());
        }
    }

    #[test]
    fn rotation_replaces_symmetric_material_and_preserves_algorithm() {
        let previous_data = SymmetricKeyData {
            key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_owned(),
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        };
        let key = KeyWithMaterial {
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
            data: KeyData::Symmetric(previous_data.clone()),
        };

        let now = Timestamp::now();
        let material = KeyRotationMaterialGeneratorImpl::default()
            .generate(
                &crate::crypto::tests::stored(&key),
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap();
        let KeyData::Symmetric(next) = material.data else {
            panic!("symmetric key expected")
        };
        assert_eq!(next.algorithm, previous_data.algorithm);
        assert_ne!(next.key, previous_data.key);
        assert!(material.jwks.is_empty());
    }

    #[test]
    fn rotation_keeps_ml_dsa_65_and_reissues_rfc9881_certificate() {
        let algorithm = AsymmetricKeyAlgorithm::MlDsa65;
        let mut previous = AsymmetricKeyGeneratorImpl
            .generate(&AsymmetricKeySpec {
                algorithm,
                signing: None,
            })
            .unwrap();
        let now = Timestamp::now();
        previous.certificate = Some(
            generate_self_signed_certificate(
                &previous.private_key,
                "https://id.unsvc.net/",
                &algorithm,
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap(),
        );
        let previous_public = previous.public_key.clone();
        let key = KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Asymmetric,
                key_use: KeyUse::Signing,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: true,
                rotated_from: None,
                created_at: Timestamp::now(),
                expires_at: None,
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: KeyData::Asymmetric(previous),
        };

        let material = KeyRotationMaterialGeneratorImpl::default()
            .generate(
                &crate::crypto::tests::stored(&key),
                now,
                now + jiff::SignedDuration::from_hours(24 * 90),
            )
            .unwrap();
        let KeyData::Asymmetric(next) = material.data else {
            panic!("asymmetric key expected")
        };
        assert_ne!(next.public_key, previous_public);
        assert_eq!(material.jwks[0].algorithm.as_str(), "ML-DSA-65");
        let cert = next.certificate.unwrap();
        assert_eq!(
            crate::crypto::x509::extract_x509_cn(&cert).unwrap(),
            "id.unsvc.net"
        );
    }
}
