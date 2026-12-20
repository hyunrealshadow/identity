use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use const_oid::ObjectIdentifier;
use der::{Encode, Header, Length, Tag, asn1::BitStringRef};
use identity_application::key::{
    asymmetric::GeneratedKeyJwk,
    kem::{KemKind, KemPrivateKey},
};
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, JwaEncryptionAlgorithm, JwkAlgorithm, PublicJwk,
    generator::KeyMaterialError,
};
use pem_rfc7468::LineEnding;

const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");
const OID_ML_KEM_768_X25519: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.62253.25722");

const ML_KEM_768_EK_LEN: usize = 1184;
const ML_KEM_1024_EK_LEN: usize = 1568;

const X25519_KEY_LEN: usize = 32;

fn internal_msg(message: impl Into<String>) -> KeyMaterialError {
    KeyMaterialError::Internal(message.into().into())
}

fn encode_sequence(body: &[u8]) -> Result<Vec<u8>, KeyMaterialError> {
    let len = Length::try_from(body.len())
        .map_err(|error| internal_msg(format!("DER seq len: {error}")))?;
    let header = Header::new(Tag::Sequence, len);
    let mut out = Vec::with_capacity(
        header
            .encoded_len()
            .map_or(0, |l| l.try_into().unwrap_or(0))
            + body.len(),
    );
    header
        .encode_to_vec(&mut out)
        .map_err(|error| internal_msg(format!("DER seq header: {error}")))?;
    out.extend_from_slice(body);
    Ok(out)
}

fn encode_spki_pem(oid: ObjectIdentifier, public_bytes: &[u8]) -> Result<String, KeyMaterialError> {
    let mut alg_id_der = Vec::new();
    oid.encode_to_vec(&mut alg_id_der)
        .map_err(|error| internal_msg(format!("DER OID: {error}")))?;
    let alg_seq = encode_sequence(&alg_id_der)?;
    let public_bits = BitStringRef::from_bytes(public_bytes)
        .map_err(|error| internal_msg(format!("DER public bits: {error}")))?;
    let mut spki_body = alg_seq;
    public_bits
        .encode_to_vec(&mut spki_body)
        .map_err(|error| internal_msg(format!("DER spki bits: {error}")))?;
    let spki_der = encode_sequence(&spki_body)?;
    pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, &spki_der)
        .map_err(|error| internal_msg(format!("PEM public encode: {error}")))
}

/// A new KEM key whose PKCS#8 private key is its seed.
pub(super) fn generate_ml_kem_key(
    algorithm: AsymmetricKeyAlgorithm,
) -> Result<AsymmetricKeyData, KeyMaterialError> {
    let kind = KemKind::from_algorithm(algorithm).ok_or_else(|| {
        KeyMaterialError::InvalidInput(format!("{algorithm} is not a KEM algorithm"))
    })?;
    let key = KemPrivateKey::generate(kind).map_err(|error| internal_msg(error.to_string()))?;
    let public_bytes = key
        .public_key()
        .map_err(|error| internal_msg(error.to_string()))?;
    let private_key = key
        .to_pkcs8_pem()
        .map_err(|error| internal_msg(error.to_string()))?;
    Ok(AsymmetricKeyData {
        public_key: encode_spki_pem(kind.oid(), &public_bytes)?,
        private_key: private_key.to_string(),
        certificate: None,
    })
}

fn parse_kem_private_key(private_key_pem: &str) -> Option<KemPrivateKey> {
    KemPrivateKey::from_pkcs8_pem(private_key_pem).ok()
}

pub(super) fn infer_ml_kem_algorithm_from_private_key_pem(
    private_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    parse_kem_private_key(private_key_pem).map(|key| key.kind().algorithm())
}

/// The ML-KEM parameter set of a public key, from its SPKI algorithm OID
/// and encapsulation key length.
pub(super) fn infer_ml_kem_algorithm_from_public_key_pem(
    public_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    let info = super::x509::parse_public_key_pem(public_key_pem)?;
    if info.parameters.is_some() {
        return None;
    }
    let length = info.public_key.len();
    if info.algorithm == OID_ML_KEM_768 && length == ML_KEM_768_EK_LEN {
        Some(AsymmetricKeyAlgorithm::MlKem768)
    } else if info.algorithm == OID_ML_KEM_1024 && length == ML_KEM_1024_EK_LEN {
        Some(AsymmetricKeyAlgorithm::MlKem1024)
    } else if info.algorithm == OID_ML_KEM_768_X25519
        && length == ML_KEM_768_EK_LEN + X25519_KEY_LEN
    {
        Some(AsymmetricKeyAlgorithm::MlKem768X25519)
    } else {
        None
    }
}

pub(super) fn ml_kem_public_jwks(
    private_key_pem: &str,
) -> Result<Option<Vec<GeneratedKeyJwk>>, KeyMaterialError> {
    let Some(key) = parse_kem_private_key(private_key_pem) else {
        return Ok(None);
    };
    let enc_algs: [JwaEncryptionAlgorithm; 2] = match key.kind() {
        KemKind::MlKem768 => [
            JwaEncryptionAlgorithm::Hpke12,
            JwaEncryptionAlgorithm::Hpke12Ke,
        ],
        KemKind::MlKem1024 => [
            JwaEncryptionAlgorithm::Hpke13,
            JwaEncryptionAlgorithm::Hpke13Ke,
        ],
        KemKind::XWing => [
            JwaEncryptionAlgorithm::Hpke9,
            JwaEncryptionAlgorithm::Hpke9Ke,
        ],
    };
    let pk_bytes = key
        .public_key()
        .map_err(|error| internal_msg(error.to_string()))?;

    let pub_b64 = URL_SAFE_NO_PAD.encode(&pk_bytes);
    let jwks = enc_algs
        .into_iter()
        .map(|enc_alg| GeneratedKeyJwk {
            algorithm: JwkAlgorithm::Encryption(enc_alg),
            jwk: PublicJwk::Akp {
                key_use: Some("enc".to_owned()),
                alg: enc_alg.as_str().to_owned(),
                kid: None,
                pub_key: pub_b64.clone(),
                x5c: None,
                x5t: None,
                x5t_s256: None,
            },
        })
        .collect();
    Ok(Some(jwks))
}
