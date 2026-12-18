use aws_lc_rs::{
    encoding::AsDer,
    signature::{
        KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
        PqdsaSigningAlgorithm,
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use const_oid::ObjectIdentifier;
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, JwaSigningAlgorithm, PublicJwk,
    generator::KeyMaterialError,
};
use jiff::Timestamp;
use pem_rfc7468::LineEnding;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::x509::{KeyUsage, SelfSignedCertificate};

const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

fn internal_msg(message: impl Into<String>) -> KeyMaterialError {
    KeyMaterialError::Internal(message.into().into())
}

fn signing_alg(
    algorithm: AsymmetricKeyAlgorithm,
) -> Result<&'static PqdsaSigningAlgorithm, KeyMaterialError> {
    match algorithm {
        AsymmetricKeyAlgorithm::MlDsa44 => Ok(&ML_DSA_44_SIGNING),
        AsymmetricKeyAlgorithm::MlDsa65 => Ok(&ML_DSA_65_SIGNING),
        AsymmetricKeyAlgorithm::MlDsa87 => Ok(&ML_DSA_87_SIGNING),
        other => Err(KeyMaterialError::InvalidInput(format!(
            "{other} is not an ML-DSA algorithm"
        ))),
    }
}

fn oid_for_algorithm(
    algorithm: AsymmetricKeyAlgorithm,
) -> Result<ObjectIdentifier, KeyMaterialError> {
    match algorithm {
        AsymmetricKeyAlgorithm::MlDsa44 => Ok(OID_ML_DSA_44),
        AsymmetricKeyAlgorithm::MlDsa65 => Ok(OID_ML_DSA_65),
        AsymmetricKeyAlgorithm::MlDsa87 => Ok(OID_ML_DSA_87),
        other => Err(KeyMaterialError::InvalidInput(format!(
            "{other} is not an ML-DSA algorithm"
        ))),
    }
}

pub(super) fn generate_ml_dsa_key(
    algorithm: AsymmetricKeyAlgorithm,
) -> Result<AsymmetricKeyData, KeyMaterialError> {
    let key_pair = PqdsaKeyPair::generate(signing_alg(algorithm)?)
        .map_err(|_| internal_msg("ML-DSA key generation failed"))?;
    let private_der = key_pair
        .to_pkcs8v1()
        .map_err(|_| internal_msg("ML-DSA PKCS#8 encoding failed"))?;
    let public_der = key_pair
        .public_key()
        .as_der()
        .map_err(|_| internal_msg("ML-DSA SPKI encoding failed"))?;
    let private_key =
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, private_der.as_ref())
            .map_err(|error| internal_msg(format!("PEM encode failed: {error}")))?;
    let public_key = pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, public_der.as_ref())
        .map_err(|error| internal_msg(format!("PEM encode failed: {error}")))?;

    Ok(AsymmetricKeyData {
        public_key,
        private_key,
        certificate: None,
    })
}

fn parse_ml_dsa_key_pair(
    private_key_pem: &str,
) -> Option<(AsymmetricKeyAlgorithm, JwaSigningAlgorithm, PqdsaKeyPair)> {
    let (label, der) = pem_rfc7468::decode_vec(private_key_pem.as_bytes()).ok()?;
    if label != "PRIVATE KEY" {
        return None;
    }
    for (asym, jwa, aws_alg) in [
        (
            AsymmetricKeyAlgorithm::MlDsa44,
            JwaSigningAlgorithm::MlDsa44,
            &ML_DSA_44_SIGNING,
        ),
        (
            AsymmetricKeyAlgorithm::MlDsa65,
            JwaSigningAlgorithm::MlDsa65,
            &ML_DSA_65_SIGNING,
        ),
        (
            AsymmetricKeyAlgorithm::MlDsa87,
            JwaSigningAlgorithm::MlDsa87,
            &ML_DSA_87_SIGNING,
        ),
    ] {
        if let Ok(key_pair) = PqdsaKeyPair::from_pkcs8(aws_alg, &der) {
            return Some((asym, jwa, key_pair));
        }
    }
    None
}

pub(super) fn infer_ml_dsa_algorithm_from_private_key_pem(
    private_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    parse_ml_dsa_key_pair(private_key_pem).map(|(asym, _, _)| asym)
}

/// The ML-DSA parameter set of a public key, from its SPKI algorithm OID.
pub(super) fn infer_ml_dsa_algorithm_from_public_key_pem(
    public_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    let info = super::x509::parse_public_key_pem(public_key_pem)?;
    let oid = info.algorithm;
    if info.parameters.is_some() {
        return None;
    }
    [
        AsymmetricKeyAlgorithm::MlDsa44,
        AsymmetricKeyAlgorithm::MlDsa65,
        AsymmetricKeyAlgorithm::MlDsa87,
    ]
    .into_iter()
    .find(|algorithm| oid_for_algorithm(*algorithm).is_ok_and(|expected| expected == oid))
}

pub(super) fn ml_dsa_public_jwk(
    private_key_pem: &str,
    key_id: &str,
    certificate_pem: Option<&str>,
) -> Result<Option<(JwaSigningAlgorithm, PublicJwk)>, KeyMaterialError> {
    let Some((_, jwa, key_pair)) = parse_ml_dsa_key_pair(private_key_pem) else {
        return Ok(None);
    };
    let pub_key = URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref());
    let (x5c, x5t, x5t_s256) = if let Some(cert_pem) = certificate_pem {
        let der = super::x509::certificate_der(cert_pem)?;
        let x5c = Some(vec![STANDARD.encode(&der)]);
        let x5t = Some(URL_SAFE_NO_PAD.encode(Sha1::digest(&der)));
        let x5t_s256 = Some(URL_SAFE_NO_PAD.encode(Sha256::digest(&der)));
        (x5c, x5t, x5t_s256)
    } else {
        (None, None, None)
    };

    Ok(Some((
        jwa,
        PublicJwk::Akp {
            key_use: Some("sig".to_owned()),
            alg: jwa.as_str().to_owned(),
            kid: Some(key_id.to_owned()),
            pub_key,
            x5c,
            x5t,
            x5t_s256,
        },
    )))
}

/// Generates an RFC 9881 self-signed X.509 v3 certificate for an ML-DSA key.
pub(super) fn generate_ml_dsa_self_signed_certificate(
    private_key_pem: &str,
    dns_name: &str,
    algorithm: AsymmetricKeyAlgorithm,
    not_before: Timestamp,
    not_after: Timestamp,
) -> Result<String, KeyMaterialError> {
    let (parsed_alg, _, key_pair) = parse_ml_dsa_key_pair(private_key_pem).ok_or_else(|| {
        KeyMaterialError::InvalidInput("invalid ML-DSA private key PEM".to_owned())
    })?;
    if parsed_alg != algorithm {
        return Err(KeyMaterialError::InvalidInput(format!(
            "private key algorithm {parsed_alg} does not match {algorithm}"
        )));
    }
    // RFC 9881 SPKI straight from the key; ML-DSA signature identifiers have no parameters.
    let spki_der = key_pair
        .public_key()
        .as_der()
        .map_err(|_| internal_msg("ML-DSA SPKI encoding failed"))?;
    let signature_algorithm_der =
        super::x509::algorithm_identifier(oid_for_algorithm(algorithm)?, false)?;
    super::x509::self_signed_certificate(
        &SelfSignedCertificate {
            dns_name,
            not_before,
            not_after,
            spki_der: spki_der.as_ref(),
            signature_algorithm_der: &signature_algorithm_der,
            key_usage: KeyUsage::DigitalSignature,
        },
        |tbs| {
            let mut signature = vec![0u8; key_pair.algorithm().signature_len()];
            let len = key_pair
                .sign(tbs, &mut signature)
                .map_err(|_| internal_msg("ML-DSA certificate signing failed"))?;
            signature.truncate(len);
            Ok(signature)
        },
    )
}
