use aws_lc_rs::{
    agreement,
    encoding::{AsBigEndian, Curve25519SeedBin},
    kem::{DecapsulationKey, ML_KEM_768, ML_KEM_1024},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use const_oid::ObjectIdentifier;
use der::{
    Decode, Encode, Header, Length, Reader, SliceReader, Tag,
    asn1::{BitStringRef, OctetStringRef, UintRef},
};
use identity_application::key::asymmetric::GeneratedKeyJwk;
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, JwaEncryptionAlgorithm, JwkAlgorithm, PublicJwk,
    generator::KeyMaterialError,
};
use pem_rfc7468::LineEnding;

const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");
const OID_ML_KEM_768_X25519: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.62253.25722");

const ML_KEM_768_EK_OFFSET: usize = 1152;
const ML_KEM_768_EK_LEN: usize = 1184;
const ML_KEM_768_DK_LEN: usize = 2400;

const ML_KEM_1024_EK_OFFSET: usize = 1536;
const ML_KEM_1024_EK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;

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

fn encode_pkcs8_and_spki(
    oid: ObjectIdentifier,
    private_bytes: &[u8],
    public_bytes: &[u8],
) -> Result<AsymmetricKeyData, KeyMaterialError> {
    let version =
        UintRef::new(&[0]).map_err(|error| internal_msg(format!("DER version: {error}")))?;
    let private_octets = OctetStringRef::new(private_bytes)
        .map_err(|error| internal_msg(format!("DER private octets: {error}")))?;

    let mut alg_id_der = Vec::new();
    oid.encode_to_vec(&mut alg_id_der)
        .map_err(|error| internal_msg(format!("DER OID: {error}")))?;
    let alg_seq = encode_sequence(&alg_id_der)?;

    let mut pkcs8_body = Vec::new();
    version
        .encode_to_vec(&mut pkcs8_body)
        .map_err(|error| internal_msg(format!("DER pkcs8 version: {error}")))?;
    pkcs8_body.extend_from_slice(&alg_seq);
    private_octets
        .encode_to_vec(&mut pkcs8_body)
        .map_err(|error| internal_msg(format!("DER pkcs8 key: {error}")))?;

    let pkcs8_der = encode_sequence(&pkcs8_body)?;

    let public_bits = BitStringRef::from_bytes(public_bytes)
        .map_err(|error| internal_msg(format!("DER public bits: {error}")))?;
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&alg_seq);
    public_bits
        .encode_to_vec(&mut spki_body)
        .map_err(|error| internal_msg(format!("DER spki bits: {error}")))?;

    let spki_der = encode_sequence(&spki_body)?;

    let private_key = pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &pkcs8_der)
        .map_err(|error| internal_msg(format!("PEM private encode: {error}")))?;
    let public_key = pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, &spki_der)
        .map_err(|error| internal_msg(format!("PEM public encode: {error}")))?;

    Ok(AsymmetricKeyData {
        public_key,
        private_key,
        certificate: None,
    })
}

pub(super) fn generate_ml_kem_key(
    algorithm: AsymmetricKeyAlgorithm,
) -> Result<AsymmetricKeyData, KeyMaterialError> {
    match algorithm {
        AsymmetricKeyAlgorithm::MlKem768 => {
            let dk = DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| internal_msg("ML-KEM-768 keygen failed"))?;
            let dk_bytes = dk
                .key_bytes()
                .map_err(|_| internal_msg("ML-KEM-768 private key export failed"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| internal_msg("ML-KEM-768 encapsulation key failed"))?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| internal_msg("ML-KEM-768 public key export failed"))?;
            encode_pkcs8_and_spki(OID_ML_KEM_768, dk_bytes.as_ref(), ek_bytes.as_ref())
        }
        AsymmetricKeyAlgorithm::MlKem1024 => {
            let dk = DecapsulationKey::generate(&ML_KEM_1024)
                .map_err(|_| internal_msg("ML-KEM-1024 keygen failed"))?;
            let dk_bytes = dk
                .key_bytes()
                .map_err(|_| internal_msg("ML-KEM-1024 private key export failed"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| internal_msg("ML-KEM-1024 encapsulation key failed"))?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| internal_msg("ML-KEM-1024 public key export failed"))?;
            encode_pkcs8_and_spki(OID_ML_KEM_1024, dk_bytes.as_ref(), ek_bytes.as_ref())
        }
        AsymmetricKeyAlgorithm::MlKem768X25519 => {
            let dk = DecapsulationKey::generate(&ML_KEM_768)
                .map_err(|_| internal_msg("MLKEM768-X25519 ML-KEM keygen failed"))?;
            let dk_bytes = dk
                .key_bytes()
                .map_err(|_| internal_msg("MLKEM768-X25519 ML-KEM private key export failed"))?;
            let ek = dk
                .encapsulation_key()
                .map_err(|_| internal_msg("MLKEM768-X25519 ML-KEM encapsulation key failed"))?;
            let ek_bytes = ek
                .key_bytes()
                .map_err(|_| internal_msg("MLKEM768-X25519 ML-KEM public key export failed"))?;

            let x_priv = agreement::PrivateKey::generate(&agreement::X25519)
                .map_err(|_| internal_msg("MLKEM768-X25519 X25519 keygen failed"))?;
            let x_pub = x_priv
                .compute_public_key()
                .map_err(|_| internal_msg("MLKEM768-X25519 X25519 public key failed"))?;
            let x_seed: Curve25519SeedBin<'static> = x_priv
                .as_be_bytes()
                .map_err(|_| internal_msg("MLKEM768-X25519 X25519 private key export failed"))?;

            let mut private_bytes =
                Vec::with_capacity(ML_KEM_768_DK_LEN + X25519_KEY_LEN + X25519_KEY_LEN);
            private_bytes.extend_from_slice(dk_bytes.as_ref());
            private_bytes.extend_from_slice(x_seed.as_ref());
            private_bytes.extend_from_slice(x_pub.as_ref());

            let mut public_bytes = Vec::with_capacity(ML_KEM_768_EK_LEN + X25519_KEY_LEN);
            public_bytes.extend_from_slice(ek_bytes.as_ref());
            public_bytes.extend_from_slice(x_pub.as_ref());

            encode_pkcs8_and_spki(OID_ML_KEM_768_X25519, &private_bytes, &public_bytes)
        }
        other => Err(KeyMaterialError::InvalidInput(format!(
            "{other} is not a KEM algorithm"
        ))),
    }
}

fn parse_kem_private_key(private_key_pem: &str) -> Option<(AsymmetricKeyAlgorithm, Vec<u8>)> {
    let (label, der_bytes) = pem_rfc7468::decode_vec(private_key_pem.as_bytes()).ok()?;
    if label != "PRIVATE KEY" {
        return None;
    }
    let mut reader = SliceReader::new(&der_bytes).ok()?;
    let (oid, sk_bytes) = reader
        .sequence(|seq| {
            let _version = UintRef::decode(seq)?;
            let oid = seq.sequence(|alg_id| {
                let oid = ObjectIdentifier::decode(alg_id)?;
                Ok::<_, der::Error>(oid)
            })?;
            let private_key: &OctetStringRef = seq.decode()?;
            Ok::<_, der::Error>((oid, private_key.as_bytes().to_vec()))
        })
        .ok()?;

    if oid == OID_ML_KEM_768 && sk_bytes.len() == ML_KEM_768_DK_LEN {
        Some((AsymmetricKeyAlgorithm::MlKem768, sk_bytes))
    } else if oid == OID_ML_KEM_1024 && sk_bytes.len() == ML_KEM_1024_DK_LEN {
        Some((AsymmetricKeyAlgorithm::MlKem1024, sk_bytes))
    } else if oid == OID_ML_KEM_768_X25519
        && sk_bytes.len() == ML_KEM_768_DK_LEN + X25519_KEY_LEN + X25519_KEY_LEN
    {
        Some((AsymmetricKeyAlgorithm::MlKem768X25519, sk_bytes))
    } else {
        None
    }
}

pub(super) fn infer_ml_kem_algorithm_from_private_key_pem(
    private_key_pem: &str,
) -> Option<AsymmetricKeyAlgorithm> {
    parse_kem_private_key(private_key_pem).map(|(alg, _)| alg)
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
    key_id: &str,
) -> Result<Option<Vec<GeneratedKeyJwk>>, KeyMaterialError> {
    let Some((alg, sk_bytes)) = parse_kem_private_key(private_key_pem) else {
        return Ok(None);
    };

    let (pk_bytes, enc_algs): (Vec<u8>, [JwaEncryptionAlgorithm; 2]) = match alg {
        AsymmetricKeyAlgorithm::MlKem768 => (
            sk_bytes[ML_KEM_768_EK_OFFSET..ML_KEM_768_EK_OFFSET + ML_KEM_768_EK_LEN].to_vec(),
            [
                JwaEncryptionAlgorithm::Hpke12,
                JwaEncryptionAlgorithm::Hpke12Ke,
            ],
        ),
        AsymmetricKeyAlgorithm::MlKem1024 => (
            sk_bytes[ML_KEM_1024_EK_OFFSET..ML_KEM_1024_EK_OFFSET + ML_KEM_1024_EK_LEN].to_vec(),
            [
                JwaEncryptionAlgorithm::Hpke13,
                JwaEncryptionAlgorithm::Hpke13Ke,
            ],
        ),
        AsymmetricKeyAlgorithm::MlKem768X25519 => {
            let mut pk = Vec::with_capacity(ML_KEM_768_EK_LEN + X25519_KEY_LEN);
            pk.extend_from_slice(
                &sk_bytes[ML_KEM_768_EK_OFFSET..ML_KEM_768_EK_OFFSET + ML_KEM_768_EK_LEN],
            );
            pk.extend_from_slice(&sk_bytes[ML_KEM_768_DK_LEN + X25519_KEY_LEN..]);
            (
                pk,
                [
                    JwaEncryptionAlgorithm::Hpke9,
                    JwaEncryptionAlgorithm::Hpke9Ke,
                ],
            )
        }
        _ => return Ok(None),
    };

    let pub_b64 = URL_SAFE_NO_PAD.encode(&pk_bytes);
    let jwks = enc_algs
        .into_iter()
        .map(|enc_alg| GeneratedKeyJwk {
            algorithm: JwkAlgorithm::Encryption(enc_alg),
            jwk: PublicJwk::Akp {
                key_use: Some("enc".to_owned()),
                alg: enc_alg.as_str().to_owned(),
                kid: Some(key_id.to_owned()),
                pub_key: pub_b64.clone(),
                x5c: None,
                x5t: None,
                x5t_s256: None,
            },
        })
        .collect();
    Ok(Some(jwks))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768, ML_KEM_1024};

    use super::{
        ML_KEM_768_EK_LEN, ML_KEM_768_EK_OFFSET, ML_KEM_1024_EK_LEN, ML_KEM_1024_EK_OFFSET,
    };

    #[test]
    fn fips_203_expanded_decapsulation_key_contains_encapsulation_key_at_expected_offset() {
        let dk768 = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let dk768_bytes = dk768.key_bytes().unwrap();
        let ek768_bytes = dk768.encapsulation_key().unwrap().key_bytes().unwrap();
        assert_eq!(
            &dk768_bytes.as_ref()[ML_KEM_768_EK_OFFSET..ML_KEM_768_EK_OFFSET + ML_KEM_768_EK_LEN],
            ek768_bytes.as_ref()
        );

        let dk1024 = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let dk1024_bytes = dk1024.key_bytes().unwrap();
        let ek1024_bytes = dk1024.encapsulation_key().unwrap().key_bytes().unwrap();
        assert_eq!(
            &dk1024_bytes.as_ref()
                [ML_KEM_1024_EK_OFFSET..ML_KEM_1024_EK_OFFSET + ML_KEM_1024_EK_LEN],
            ek1024_bytes.as_ref()
        );
    }
}
