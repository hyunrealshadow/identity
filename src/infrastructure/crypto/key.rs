use std::error::Error;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use const_oid::ObjectIdentifier;
use der::{Decode, Reader, SliceReader, asn1::UintRef};
use identity_domain::key::{
    JwaSigningAlgorithm,
    generator::{AsymmetricKeyGenerator, AsymmetricKeySpec, KeyMaterialError},
    model::{AsymmetricKeyAlgorithm, AsymmetricKeyData},
};
use josekit::{
    jwk::{
        Jwk, KeyPair,
        alg::{
            ec::{EcCurve, EcKeyPair},
            ecx::{EcxCurve, EcxKeyPair},
            ed::{EdCurve, EdKeyPair},
            rsa::RsaKeyPair,
            rsapss::RsaPssKeyPair,
        },
    },
    jws::{ES256, ES256K, ES384, ES512, EdDSA, PS256, PS384, PS512, RS256, RS384, RS512},
    util::HashAlgorithm,
};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn internal<E>(error: E) -> KeyMaterialError
where
    E: Error + Send + Sync + 'static,
{
    KeyMaterialError::Internal(Box::new(error))
}

/// Encodes bytes as base64url (RFC 4648 §5): URL-safe alphabet, no padding.
pub(super) fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn apply_certificate_params(jwk: &mut Jwk, cert_pem: &str) -> Result<(), KeyMaterialError> {
    let der = super::x509::certificate_der(cert_pem)?;

    // x5c: base64-standard-encoded DER, wrapped in a JSON array (single cert)
    let x5c_value = STANDARD.encode(&der);
    jwk.set_parameter("x5c", Some(json!([x5c_value])))
        .map_err(internal)?;

    // x5t: SHA-1 thumbprint, base64url-encoded
    jwk.set_parameter("x5t", Some(json!(base64url_encode(&Sha1::digest(&der)))))
        .map_err(internal)?;

    // x5t#S256: SHA-256 thumbprint, base64url-encoded
    jwk.set_parameter(
        "x5t#S256",
        Some(json!(base64url_encode(&Sha256::digest(&der)))),
    )
    .map_err(internal)?;

    Ok(())
}

pub struct AsymmetricKeyGeneratorImpl;

impl AsymmetricKeyGenerator for AsymmetricKeyGeneratorImpl {
    fn generate(&self, spec: &AsymmetricKeySpec) -> Result<AsymmetricKeyData, KeyMaterialError> {
        match spec.algorithm {
            AsymmetricKeyAlgorithm::MlDsa44
            | AsymmetricKeyAlgorithm::MlDsa65
            | AsymmetricKeyAlgorithm::MlDsa87 => super::ml_dsa::generate_ml_dsa_key(spec.algorithm),
            AsymmetricKeyAlgorithm::MlKem768X25519
            | AsymmetricKeyAlgorithm::MlKem768
            | AsymmetricKeyAlgorithm::MlKem1024 => {
                super::ml_kem::generate_ml_kem_key(spec.algorithm)
            }
            AsymmetricKeyAlgorithm::Rsa2048
            | AsymmetricKeyAlgorithm::Rsa3072
            | AsymmetricKeyAlgorithm::Rsa4096 => {
                let bits = spec.algorithm.rsa_bits().unwrap_or(2048);
                match spec.signing {
                    Some(
                        signing @ (JwaSigningAlgorithm::Ps256
                        | JwaSigningAlgorithm::Ps384
                        | JwaSigningAlgorithm::Ps512),
                    ) => generate_rsa_pss_key(bits, signing),
                    _ => generate_rsa_key(bits),
                }
            }
            AsymmetricKeyAlgorithm::EcdsaP256 => generate_p256_key(),
            AsymmetricKeyAlgorithm::EcdsaP384 => generate_p384_key(),
            AsymmetricKeyAlgorithm::EcdsaP521 => generate_p521_key(),
            AsymmetricKeyAlgorithm::EcdsaSecp256k1 => generate_k256_key(),
            AsymmetricKeyAlgorithm::Ed25519 => generate_ed25519_key(),
            AsymmetricKeyAlgorithm::Ed448 => generate_ed448_key(),
            AsymmetricKeyAlgorithm::X25519 => generate_x25519_key(),
            AsymmetricKeyAlgorithm::X448 => generate_x448_key(),
        }
    }
}

pub(super) fn generate_rsa_key(bits: usize) -> Result<AsymmetricKeyData, KeyMaterialError> {
    if bits < 2048 {
        return Err(KeyMaterialError::InvalidInput(
            "rsa bits must be at least 2048".to_owned(),
        ));
    }

    let jwk = Jwk::generate_rsa_key(bits as u32).map_err(internal)?;
    build_key_data(&jwk)
}

/// An RSA key restricted to the PSS parameters of `signing`, which RSA-PSS
/// signers require.
pub(super) fn generate_rsa_pss_key(
    bits: usize,
    signing: JwaSigningAlgorithm,
) -> Result<AsymmetricKeyData, KeyMaterialError> {
    if bits < 2048 {
        return Err(KeyMaterialError::InvalidInput(
            "rsa bits must be at least 2048".to_owned(),
        ));
    }
    let (hash, salt_len) = match signing {
        JwaSigningAlgorithm::Ps256 => (HashAlgorithm::Sha256, 32),
        JwaSigningAlgorithm::Ps384 => (HashAlgorithm::Sha384, 48),
        JwaSigningAlgorithm::Ps512 => (HashAlgorithm::Sha512, 64),
        other => {
            return Err(KeyMaterialError::InvalidInput(format!(
                "{other} does not use RSA-PSS"
            )));
        }
    };
    let pair = RsaPssKeyPair::generate(bits as u32, hash, hash, salt_len).map_err(internal)?;
    Ok(AsymmetricKeyData {
        private_key: String::from_utf8(pair.to_pem_private_key()).map_err(internal)?,
        public_key: String::from_utf8(pair.to_pem_public_key()).map_err(internal)?,
        certificate: None,
    })
}

pub(super) fn generate_p256_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ec_key(EcCurve::P256).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_p384_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ec_key(EcCurve::P384).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_p521_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ec_key(EcCurve::P521).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_k256_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ec_key(EcCurve::Secp256k1).map_err(internal)?;
    build_key_data(&jwk)
}

pub(super) fn generate_ed25519_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ed_key(EdCurve::Ed25519).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_ed448_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ed_key(EdCurve::Ed448).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_x25519_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ecx_key(EcxCurve::X25519).map_err(internal)?;
    build_key_data(&jwk)
}

fn generate_x448_key() -> Result<AsymmetricKeyData, KeyMaterialError> {
    let jwk = Jwk::generate_ecx_key(EcxCurve::X448).map_err(internal)?;
    build_key_data(&jwk)
}

fn build_key_data(jwk: &Jwk) -> Result<AsymmetricKeyData, KeyMaterialError> {
    let private_key = export_private_pem(jwk)?;
    let public_key = export_public_pem(jwk)?;

    Ok(AsymmetricKeyData {
        private_key,
        public_key,
        certificate: None,
    })
}

pub fn infer_algorithm_from_private_key_pem(
    private_key_pem: &str,
) -> Result<AsymmetricKeyAlgorithm, KeyMaterialError> {
    if let Some(algorithm) =
        super::ml_dsa::infer_ml_dsa_algorithm_from_private_key_pem(private_key_pem)
    {
        return Ok(algorithm);
    }
    if let Some(algorithm) =
        super::ml_kem::infer_ml_kem_algorithm_from_private_key_pem(private_key_pem)
    {
        return Ok(algorithm);
    }

    // RSASSA-PSS keys are RSA keys too: size them alike.
    let rsa_bytes = RsaKeyPair::from_pem(private_key_pem)
        .map(|key_pair| key_pair.key_len())
        .or_else(|_| {
            RsaPssKeyPair::from_pem(private_key_pem, None, None, None)
                .map(|key_pair| key_pair.key_len())
        });
    if let Ok(bytes) = rsa_bytes {
        let bits = bytes as usize * 8;
        return AsymmetricKeyAlgorithm::from_rsa_bits(bits).ok_or_else(|| {
            KeyMaterialError::InvalidInput(format!("unsupported rsa key size: {bits}"))
        });
    }

    if let Ok(key_pair) = EcKeyPair::from_pem(private_key_pem, None) {
        return Ok(match key_pair.curve() {
            EcCurve::P256 => AsymmetricKeyAlgorithm::EcdsaP256,
            EcCurve::P384 => AsymmetricKeyAlgorithm::EcdsaP384,
            EcCurve::P521 => AsymmetricKeyAlgorithm::EcdsaP521,
            EcCurve::Secp256k1 => AsymmetricKeyAlgorithm::EcdsaSecp256k1,
        });
    }

    if let Ok(key_pair) = EdKeyPair::from_pem(private_key_pem) {
        return Ok(match key_pair.curve() {
            EdCurve::Ed25519 => AsymmetricKeyAlgorithm::Ed25519,
            EdCurve::Ed448 => AsymmetricKeyAlgorithm::Ed448,
        });
    }

    if let Ok(key_pair) = EcxKeyPair::from_pem(private_key_pem) {
        return Ok(match key_pair.curve() {
            EcxCurve::X25519 => AsymmetricKeyAlgorithm::X25519,
            EcxCurve::X448 => AsymmetricKeyAlgorithm::X448,
        });
    }

    Err(KeyMaterialError::InvalidInput(
        "unsupported private key format".to_owned(),
    ))
}

pub fn jwa_algorithm_can_sign(jwa: JwaSigningAlgorithm, private_key_pem: &[u8]) -> bool {
    match jwa {
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => std::str::from_utf8(private_key_pem)
            .ok()
            .and_then(super::ml_dsa::infer_ml_dsa_algorithm_from_private_key_pem)
            .is_some_and(|alg| JwaSigningAlgorithm::primary_for_key_type(&alg) == Some(jwa)),
        JwaSigningAlgorithm::Rs256 => RS256.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Rs384 => RS384.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Rs512 => RS512.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Ps256 => PS256.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Ps384 => PS384.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Ps512 => PS512.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Es256 => ES256.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Es384 => ES384.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Es512 => ES512.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::Es256k => ES256K.signer_from_pem(private_key_pem).is_ok(),
        JwaSigningAlgorithm::EdDsa => EdDSA.signer_from_pem(private_key_pem).is_ok(),
    }
}

/// The algorithms a key signs with, told from its public key alone so the
/// private key stays sealed: the key type from the SPKI algorithm, then the
/// algorithms of that type a verifier accepts the key for.
#[must_use]
pub fn signing_algorithms_for_public_key_pem(public_key_pem: &str) -> Vec<JwaSigningAlgorithm> {
    let Some(algorithm) = infer_algorithm_from_public_key_pem(public_key_pem) else {
        return vec![];
    };
    JwaSigningAlgorithm::trials_for_key_type(&algorithm)
        .iter()
        .copied()
        .filter(|jwa| jwa_algorithm_can_verify(*jwa, public_key_pem))
        .collect()
}

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_SECP256K1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.10");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_X448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.111");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");

/// Whether a public key is restricted to RSA-PSS.
pub(super) fn is_rsa_pss_public_key_pem(public_key_pem: &str) -> bool {
    super::x509::parse_public_key_pem(public_key_pem)
        .is_some_and(|info| info.algorithm == OID_RSASSA_PSS)
}

/// The key type of a public key PEM, from its SPKI algorithm identifier.
pub(super) fn infer_algorithm_from_public_key_pem(
    public_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    if let Some(algorithm) =
        super::ml_dsa::infer_ml_dsa_algorithm_from_public_key_pem(public_key_pem)
            .or_else(|| super::ml_kem::infer_ml_kem_algorithm_from_public_key_pem(public_key_pem))
    {
        return Some(algorithm);
    }
    let info = super::x509::parse_public_key_pem(public_key_pem)?;
    let oid = info.algorithm;
    if oid == OID_RSA || oid == OID_RSASSA_PSS {
        let modulus_bytes = SliceReader::new(&info.public_key)
            .ok()?
            .sequence(|seq| {
                let modulus = UintRef::decode(seq)?;
                let _exponent = UintRef::decode(seq)?;
                Ok::<_, der::Error>(modulus.as_bytes().len())
            })
            .ok()?;
        return AsymmetricKeyAlgorithm::from_rsa_bits(modulus_bytes * 8);
    }
    if oid == OID_EC_PUBLIC_KEY {
        let curve: ObjectIdentifier = info.parameters?.decode_as().ok()?;
        return [
            (OID_P256, AsymmetricKeyAlgorithm::EcdsaP256),
            (OID_P384, AsymmetricKeyAlgorithm::EcdsaP384),
            (OID_P521, AsymmetricKeyAlgorithm::EcdsaP521),
            (OID_SECP256K1, AsymmetricKeyAlgorithm::EcdsaSecp256k1),
        ]
        .into_iter()
        .find_map(|(expected, algorithm)| (expected == curve).then_some(algorithm));
    }
    [
        (OID_ED25519, AsymmetricKeyAlgorithm::Ed25519),
        (OID_ED448, AsymmetricKeyAlgorithm::Ed448),
        (OID_X25519, AsymmetricKeyAlgorithm::X25519),
        (OID_X448, AsymmetricKeyAlgorithm::X448),
    ]
    .into_iter()
    .find_map(|(expected, algorithm)| (expected == oid).then_some(algorithm))
}

fn jwa_algorithm_can_verify(jwa: JwaSigningAlgorithm, public_key_pem: &str) -> bool {
    let pem = public_key_pem.as_bytes();
    match jwa {
        JwaSigningAlgorithm::MlDsa44
        | JwaSigningAlgorithm::MlDsa65
        | JwaSigningAlgorithm::MlDsa87 => {
            super::ml_dsa::infer_ml_dsa_algorithm_from_public_key_pem(public_key_pem)
                .is_some_and(|alg| JwaSigningAlgorithm::primary_for_key_type(&alg) == Some(jwa))
        }
        JwaSigningAlgorithm::Rs256 => RS256.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Rs384 => RS384.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Rs512 => RS512.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Ps256 => PS256.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Ps384 => PS384.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Ps512 => PS512.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Es256 => ES256.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Es384 => ES384.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Es512 => ES512.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::Es256k => ES256K.verifier_from_pem(pem).is_ok(),
        JwaSigningAlgorithm::EdDsa => EdDSA.verifier_from_pem(pem).is_ok(),
    }
}

pub fn public_jwk_from_private_key_pem(
    private_key_pem: &str,
    key_id: Option<&str>,
    certificate_pem: Option<&str>,
) -> Result<Jwk, KeyMaterialError> {
    let alg = primary_jwa_algorithm_for_private_key(private_key_pem)?;
    let mut jwk = public_jwk_from_private_key_pem_without_alg(private_key_pem)?;

    jwk.set_key_use("sig");
    jwk.set_algorithm(alg.as_str());
    if let Some(key_id) = key_id {
        jwk.set_key_id(key_id);
    }

    if let Some(cert_pem) = certificate_pem {
        apply_certificate_params(&mut jwk, cert_pem)?;
    }

    Ok(jwk)
}

pub fn generate_all_jwks_for_key(
    private_key_pem: &str,
    key_id: &str,
    certificate_pem: Option<&str>,
) -> Result<Vec<(String, Jwk)>, KeyMaterialError> {
    let alg = primary_jwa_algorithm_for_private_key(private_key_pem)?;
    generate_jwks_for_key(private_key_pem, key_id, certificate_pem, &[alg])
}

/// Public JWK bindings for a key that signs with `signing` only. Each signing
/// algorithm must be one the key can sign with.
pub fn generate_jwks_for_key(
    private_key_pem: &str,
    key_id: &str,
    certificate_pem: Option<&str>,
    signing: &[JwaSigningAlgorithm],
) -> Result<Vec<(String, Jwk)>, KeyMaterialError> {
    let pem = private_key_pem.as_bytes();
    let mut base_jwk = public_jwk_from_private_key_pem_without_alg(private_key_pem)?;
    base_jwk.set_key_use("sig");
    base_jwk.set_key_id(key_id);

    if let Some(cert_pem) = certificate_pem {
        apply_certificate_params(&mut base_jwk, cert_pem)?;
    }

    let mut jwks = Vec::with_capacity(signing.len());
    for alg in signing {
        if !jwa_algorithm_can_sign(*alg, pem) {
            return Err(KeyMaterialError::InvalidInput(format!(
                "the key cannot sign with {alg}"
            )));
        }
        let mut signing_jwk = base_jwk.clone();
        signing_jwk.set_algorithm(alg.as_str());
        jwks.push((alg.as_str().to_owned(), signing_jwk));
    }
    Ok(jwks)
}

/// Public JWK bindings for a request encryption key, one per JWE algorithm
/// its type decrypts. A key that signs never gets these.
pub fn generate_encryption_jwks_for_key(
    private_key_pem: &str,
    key_id: &str,
) -> Result<Vec<(String, Jwk)>, KeyMaterialError> {
    let algorithm = infer_algorithm_from_private_key_pem(private_key_pem)?;
    let mut base_jwk = public_jwk_from_private_key_pem_without_alg(private_key_pem)?;
    base_jwk.set_key_use("enc");
    base_jwk.set_key_id(key_id);
    Ok(algorithm
        .encryption_algorithms()
        .iter()
        .map(|encryption| {
            let mut jwk = base_jwk.clone();
            jwk.set_algorithm(encryption.as_str());
            (encryption.as_str().to_owned(), jwk)
        })
        .collect())
}

fn primary_jwa_algorithm_for_private_key(
    private_key_pem: &str,
) -> Result<JwaSigningAlgorithm, KeyMaterialError> {
    if let Some(alg) = primary_rsa_pss_jwa_algorithm(private_key_pem)? {
        return Ok(alg);
    }

    let algorithm = infer_algorithm_from_private_key_pem(private_key_pem)?;
    JwaSigningAlgorithm::primary_for_key_type(&algorithm)
        .ok_or_else(|| KeyMaterialError::InvalidInput(format!("{algorithm} keys cannot sign")))
}

fn primary_rsa_pss_jwa_algorithm(
    private_key_pem: &str,
) -> Result<Option<JwaSigningAlgorithm>, KeyMaterialError> {
    if RsaPssKeyPair::from_pem(private_key_pem, None, None, None).is_err() {
        return Ok(None);
    }

    let pem = private_key_pem.as_bytes();
    if PS256.signer_from_pem(pem).is_ok() {
        return Ok(Some(JwaSigningAlgorithm::Ps256));
    }
    if PS384.signer_from_pem(pem).is_ok() {
        return Ok(Some(JwaSigningAlgorithm::Ps384));
    }
    if PS512.signer_from_pem(pem).is_ok() {
        return Ok(Some(JwaSigningAlgorithm::Ps512));
    }

    Err(KeyMaterialError::InvalidInput(
        "unsupported rsa-pss parameters".to_owned(),
    ))
}

fn public_jwk_from_private_key_pem_without_alg(
    private_key_pem: &str,
) -> Result<Jwk, KeyMaterialError> {
    if let Ok(key_pair) = RsaPssKeyPair::from_pem(private_key_pem, None, None, None) {
        return Ok(key_pair.to_jwk_public_key());
    }

    if let Ok(key_pair) = RsaKeyPair::from_pem(private_key_pem) {
        return Ok(key_pair.to_jwk_public_key());
    }

    if let Ok(key_pair) = EcKeyPair::from_pem(private_key_pem, None) {
        return Ok(key_pair.to_jwk_public_key());
    }

    if let Ok(key_pair) = EdKeyPair::from_pem(private_key_pem) {
        return Ok(key_pair.to_jwk_public_key());
    }

    if let Ok(key_pair) = EcxKeyPair::from_pem(private_key_pem) {
        return Ok(key_pair.to_jwk_public_key());
    }

    Err(KeyMaterialError::InvalidInput(
        "unsupported private key format".to_owned(),
    ))
}

fn export_private_pem(jwk: &Jwk) -> Result<String, KeyMaterialError> {
    export_pem(jwk, true)
}

fn export_public_pem(jwk: &Jwk) -> Result<String, KeyMaterialError> {
    export_pem(jwk, false)
}

fn export_pem(jwk: &Jwk, private: bool) -> Result<String, KeyMaterialError> {
    let pem = match jwk.key_type() {
        "RSA" => {
            let key_pair = RsaKeyPair::from_jwk(jwk).map_err(internal)?;
            if private {
                key_pair.to_pem_private_key()
            } else {
                key_pair.to_pem_public_key()
            }
        }
        "EC" => {
            let key_pair = EcKeyPair::from_jwk(jwk).map_err(internal)?;
            if private {
                key_pair.to_pem_private_key()
            } else {
                key_pair.to_pem_public_key()
            }
        }
        "OKP" => {
            let curve = jwk.curve().ok_or_else(|| {
                KeyMaterialError::InvalidInput("okp key is missing curve metadata".to_owned())
            })?;

            match curve {
                "Ed25519" | "Ed448" => {
                    let key_pair = EdKeyPair::from_jwk(jwk).map_err(internal)?;
                    if private {
                        key_pair.to_pem_private_key()
                    } else {
                        key_pair.to_pem_public_key()
                    }
                }
                "X25519" | "X448" => {
                    let key_pair = EcxKeyPair::from_jwk(jwk).map_err(internal)?;
                    if private {
                        key_pair.to_pem_private_key()
                    } else {
                        key_pair.to_pem_public_key()
                    }
                }
                _ => {
                    return Err(KeyMaterialError::InvalidInput(format!(
                        "unsupported okp curve: {curve}"
                    )));
                }
            }
        }
        key_type => {
            return Err(KeyMaterialError::InvalidInput(format!(
                "unsupported jwk key type: {key_type}"
            )));
        }
    };

    String::from_utf8(pem).map_err(internal)
}
