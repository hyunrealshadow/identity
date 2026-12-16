use std::error::Error;

use const_oid::ObjectIdentifier;
use identity_domain::key::{generator::KeyMaterialError, model::AsymmetricKeyAlgorithm};
use jiff::Timestamp;
use josekit::{
    jwk::{
        KeyPair,
        alg::{
            ec::{EcCurve, EcKeyPair},
            ed::{EdCurve, EdKeyPair},
            rsa::RsaKeyPair,
            rsapss::RsaPssKeyPair,
        },
    },
    jws::{ES256, ES256K, ES384, ES512, EdDSA, JwsSigner, PS256, PS384, PS512, RS256, RS512},
};
use url::Url;

use super::x509::{self, KeyUsage, SelfSignedCertificate};

const OID_SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_WITH_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");

fn internal<E>(error: E) -> KeyMaterialError
where
    E: Error + Send + Sync + 'static,
{
    KeyMaterialError::Internal(Box::new(error))
}

fn invalid_key(algorithm: &AsymmetricKeyAlgorithm) -> KeyMaterialError {
    KeyMaterialError::InvalidInput(format!("private key is not a usable {algorithm} key"))
}

/// The key's public half, the certificate signature it makes and its signer.
struct CertificateKey {
    spki_der: Vec<u8>,
    signature_algorithm_der: Vec<u8>,
    key_usage: KeyUsage,
    signer: Box<dyn JwsSigner>,
    /// JWS ECDSA signatures are `r || s`; X.509 wants them DER encoded.
    ecdsa: bool,
}

pub fn generate_self_signed_certificate(
    private_key_pem: &str,
    domain: &str,
    algorithm: &AsymmetricKeyAlgorithm,
    not_before: Timestamp,
    not_after: Timestamp,
) -> Result<String, KeyMaterialError> {
    if not_after <= not_before {
        return Err(KeyMaterialError::InvalidInput(
            "certificate not_after must be after not_before".to_owned(),
        ));
    }
    let dns_name = certificate_dns_name(domain).ok_or_else(|| {
        KeyMaterialError::InvalidInput("certificate domain must contain a DNS hostname".to_owned())
    })?;
    if algorithm.is_kem() {
        return Err(KeyMaterialError::InvalidInput(format!(
            "{algorithm} keys do not support X.509 certificates"
        )));
    }
    if algorithm.is_post_quantum() {
        return super::ml_dsa::generate_ml_dsa_self_signed_certificate(
            private_key_pem,
            &dns_name,
            *algorithm,
            not_before,
            not_after,
        );
    }
    let key = certificate_key(private_key_pem, algorithm)?;
    x509::self_signed_certificate(
        &SelfSignedCertificate {
            dns_name: &dns_name,
            not_before,
            not_after,
            spki_der: &key.spki_der,
            signature_algorithm_der: &key.signature_algorithm_der,
            key_usage: key.key_usage,
        },
        |tbs| {
            let signature = key.signer.sign(tbs).map_err(internal)?;
            if key.ecdsa {
                x509::ecdsa_signature_der(&signature)
            } else {
                Ok(signature)
            }
        },
    )
}

fn certificate_dns_name(domain: &str) -> Option<String> {
    let domain = domain.trim();
    let url = if domain.contains("://") {
        Url::parse(domain).ok()?
    } else {
        Url::parse(&format!("https://{domain}")).ok()?
    };
    let host = url.host_str()?.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_owned())
}

fn certificate_key(
    private_key_pem: &str,
    algorithm: &AsymmetricKeyAlgorithm,
) -> Result<CertificateKey, KeyMaterialError> {
    let pem = private_key_pem.as_bytes();
    if algorithm.is_rsa() {
        // An RSASSA-PSS key fixes its own hash, MGF and salt; its certificate
        // signature carries the same parameters as its SubjectPublicKeyInfo.
        if let Ok(key_pair) = RsaPssKeyPair::from_pem(pem, None, None, None) {
            let spki_der = key_pair.to_der_public_key();
            let signer: Box<dyn JwsSigner> = if let Ok(signer) = PS256.signer_from_pem(pem) {
                Box::new(signer)
            } else if let Ok(signer) = PS384.signer_from_pem(pem) {
                Box::new(signer)
            } else if let Ok(signer) = PS512.signer_from_pem(pem) {
                Box::new(signer)
            } else {
                return Err(KeyMaterialError::InvalidInput(
                    "unsupported RSA-PSS certificate signing digest".to_owned(),
                ));
            };
            return Ok(CertificateKey {
                signature_algorithm_der: x509::spki_algorithm_identifier(&spki_der)?,
                spki_der,
                key_usage: KeyUsage::KeyEncipherment,
                signer,
                ecdsa: false,
            });
        }
        let key_pair = RsaKeyPair::from_pem(pem).map_err(|_| invalid_key(algorithm))?;
        let (oid, signer): (_, Box<dyn JwsSigner>) =
            if *algorithm == AsymmetricKeyAlgorithm::Rsa4096 {
                (
                    OID_SHA512_WITH_RSA,
                    Box::new(RS512.signer_from_pem(pem).map_err(internal)?),
                )
            } else {
                (
                    OID_SHA256_WITH_RSA,
                    Box::new(RS256.signer_from_pem(pem).map_err(internal)?),
                )
            };
        return Ok(CertificateKey {
            spki_der: key_pair.to_der_public_key(),
            signature_algorithm_der: x509::algorithm_identifier(oid, true)?,
            key_usage: KeyUsage::KeyEncipherment,
            signer,
            ecdsa: false,
        });
    }

    let ecdsa = |curve: EcCurve,
                 oid: ObjectIdentifier,
                 signer: Result<Box<dyn JwsSigner>, josekit::JoseError>|
     -> Result<CertificateKey, KeyMaterialError> {
        let key_pair = EcKeyPair::from_pem(pem, Some(curve)).map_err(|_| invalid_key(algorithm))?;
        Ok(CertificateKey {
            spki_der: key_pair.to_der_public_key(),
            signature_algorithm_der: x509::algorithm_identifier(oid, false)?,
            key_usage: KeyUsage::KeyAgreement,
            signer: signer.map_err(internal)?,
            ecdsa: true,
        })
    };
    let eddsa =
        |curve: EdCurve, oid: ObjectIdentifier| -> Result<CertificateKey, KeyMaterialError> {
            let key_pair = EdKeyPair::from_pem(pem).map_err(|_| invalid_key(algorithm))?;
            if key_pair.curve() != curve {
                return Err(invalid_key(algorithm));
            }
            Ok(CertificateKey {
                spki_der: key_pair.to_der_public_key(),
                signature_algorithm_der: x509::algorithm_identifier(oid, false)?,
                key_usage: KeyUsage::DigitalSignature,
                signer: Box::new(EdDSA.signer_from_pem(pem).map_err(internal)?),
                ecdsa: false,
            })
        };
    let boxed = |signer: Result<_, josekit::JoseError>| {
        signer.map(|signer| Box::new(signer) as Box<dyn JwsSigner>)
    };
    match algorithm {
        AsymmetricKeyAlgorithm::EcdsaP256 => ecdsa(
            EcCurve::P256,
            OID_ECDSA_WITH_SHA256,
            boxed(ES256.signer_from_pem(pem)),
        ),
        AsymmetricKeyAlgorithm::EcdsaP384 => ecdsa(
            EcCurve::P384,
            OID_ECDSA_WITH_SHA384,
            boxed(ES384.signer_from_pem(pem)),
        ),
        AsymmetricKeyAlgorithm::EcdsaP521 => ecdsa(
            EcCurve::P521,
            OID_ECDSA_WITH_SHA512,
            boxed(ES512.signer_from_pem(pem)),
        ),
        AsymmetricKeyAlgorithm::EcdsaSecp256k1 => ecdsa(
            EcCurve::Secp256k1,
            OID_ECDSA_WITH_SHA256,
            boxed(ES256K.signer_from_pem(pem)),
        ),
        AsymmetricKeyAlgorithm::Ed25519 => eddsa(EdCurve::Ed25519, OID_ED25519),
        AsymmetricKeyAlgorithm::Ed448 => eddsa(EdCurve::Ed448, OID_ED448),
        other => Err(KeyMaterialError::InvalidInput(format!(
            "{other} keys do not support X.509 certificates"
        ))),
    }
}
