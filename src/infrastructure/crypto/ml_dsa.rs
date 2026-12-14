use std::time::{Duration, UNIX_EPOCH};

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
use der::{
    AnyRef, DateTime as DerDateTime, Decode, Encode, Reader, SliceReader, Tag, TagMode, TagNumber,
    Tagged,
    asn1::{
        BitStringRef, ContextSpecific, ContextSpecificRef, GeneralizedTime, Ia5StringRef,
        OctetStringRef, SetOfVec, UintRef, UtcTime, Utf8StringRef,
    },
};
use identity_domain::key::{
    AsymmetricKeyAlgorithm, AsymmetricKeyData, JwaSigningAlgorithm, PublicJwk,
    generator::KeyMaterialError,
};
use jiff::Timestamp;
use pem_rfc7468::LineEnding;
use rand::{RngExt, rng};
use sha1::Sha1;
use sha2::{Digest, Sha256};

const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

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
        let (label, der) = pem_rfc7468::decode_vec(cert_pem.as_bytes()).map_err(|error| {
            KeyMaterialError::InvalidInput(format!("invalid cert PEM: {error}"))
        })?;
        if label != "CERTIFICATE" {
            return Err(KeyMaterialError::InvalidInput(
                "certificate PEM must have CERTIFICATE label".to_owned(),
            ));
        }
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
    if not_after <= not_before {
        return Err(KeyMaterialError::InvalidInput(
            "certificate not_after must be after not_before".to_owned(),
        ));
    }
    let (parsed_alg, _, key_pair) = parse_ml_dsa_key_pair(private_key_pem).ok_or_else(|| {
        KeyMaterialError::InvalidInput("invalid ML-DSA private key PEM".to_owned())
    })?;
    if parsed_alg != algorithm {
        return Err(KeyMaterialError::InvalidInput(format!(
            "private key algorithm {parsed_alg} does not match {algorithm}"
        )));
    }

    let sig_oid = oid_for_algorithm(algorithm)?;
    let sig_alg_der = encode_sequence(&sig_oid.to_der().map_err(der_err)?);

    // version: [0] EXPLICIT INTEGER 2 (v3)
    let version_der = ContextSpecificRef {
        tag_number: TagNumber(0),
        tag_mode: TagMode::Explicit,
        value: &2u8,
    }
    .to_der()
    .map_err(der_err)?;

    // serialNumber: positive 128-bit random integer
    let mut serial_bytes = [0u8; 16];
    rng().fill(&mut serial_bytes);
    serial_bytes[0] &= 0x7f;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let serial_der = UintRef::new(&serial_bytes)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;

    // issuer & subject: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String dns_name } } }
    let cn_oid_der = OID_COMMON_NAME.to_der().map_err(der_err)?;
    let cn_val_der = Utf8StringRef::new(dns_name)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let atv_der = encode_sequence(&[cn_oid_der, cn_val_der].concat());
    let rdn_der = encode_set(&atv_der);
    let name_der = encode_sequence(&rdn_der);

    // validity: SEQUENCE { notBefore, notAfter }
    let validity_der =
        encode_sequence(&[encode_x509_time(not_before)?, encode_x509_time(not_after)?].concat());

    // subjectPublicKeyInfo: RFC 9881 SPKI DER directly from aws-lc-rs
    let spki_der = key_pair
        .public_key()
        .as_der()
        .map_err(|_| internal_msg("ML-DSA SPKI encoding failed"))?;

    // extensions: [3] EXPLICIT SEQUENCE OF Extension
    let extensions_der = encode_extensions(key_pair.public_key().as_ref(), dns_name)?;

    let tbs_der = encode_sequence(
        &[
            version_der,
            serial_der,
            sig_alg_der.clone(),
            name_der.clone(),
            validity_der,
            name_der,
            spki_der.as_ref().to_vec(),
            extensions_der,
        ]
        .concat(),
    );

    let mut signature = vec![0u8; key_pair.algorithm().signature_len()];
    let sig_len = key_pair
        .sign(&tbs_der, &mut signature)
        .map_err(|_| internal_msg("ML-DSA certificate signing failed"))?;
    signature.truncate(sig_len);

    let sig_bits_der = BitStringRef::from_bytes(&signature)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;

    let cert_der = encode_sequence(&[tbs_der, sig_alg_der, sig_bits_der].concat());
    pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
        .map_err(|error| internal_msg(format!("PEM encode failed: {error}")))
}

fn encode_extensions(raw_pub_key: &[u8], dns_name: &str) -> Result<Vec<u8>, KeyMaterialError> {
    // BasicConstraints (2.5.29.19, critical = true, value = empty SEQUENCE)
    let bc = encode_extension(OID_BASIC_CONSTRAINTS, true, &encode_sequence(&[]))?;

    // KeyUsage (2.5.29.15, critical = true, value = BIT STRING digitalSignature (bit 0))
    let ku_bits = BitStringRef::new(7, &[0x80])
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let ku = encode_extension(OID_KEY_USAGE, true, &ku_bits)?;

    // SubjectKeyIdentifier (2.5.29.14, value = OCTET STRING(SHA-1(raw_pub_key)))
    let ski_digest = Sha1::digest(raw_pub_key);
    let ski_val = OctetStringRef::new(&ski_digest)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let ski = encode_extension(OID_SUBJECT_KEY_IDENTIFIER, false, &ski_val)?;

    // SubjectAlternativeName (2.5.29.17, value = SEQUENCE { [2] IMPLICIT IA5String(dns_name) })
    let dns_ia5 = Ia5StringRef::new(dns_name).map_err(der_err)?;
    let san_entry = ContextSpecificRef {
        tag_number: TagNumber(2),
        tag_mode: TagMode::Implicit,
        value: &dns_ia5,
    }
    .to_der()
    .map_err(der_err)?;
    let san = encode_extension(OID_SUBJECT_ALT_NAME, false, &encode_sequence(&san_entry))?;

    let seq = encode_sequence(&[bc, ku, ski, san].concat());
    let any = AnyRef::from_der(&seq).map_err(der_err)?;
    ContextSpecificRef {
        tag_number: TagNumber(3),
        tag_mode: TagMode::Explicit,
        value: &any,
    }
    .to_der()
    .map_err(der_err)
}

fn encode_extension(
    oid: ObjectIdentifier,
    critical: bool,
    extn_value: &[u8],
) -> Result<Vec<u8>, KeyMaterialError> {
    let mut parts = Vec::new();
    parts.extend_from_slice(&oid.to_der().map_err(der_err)?);
    if critical {
        parts.extend_from_slice(&true.to_der().map_err(der_err)?);
    }
    parts.extend_from_slice(
        &OctetStringRef::new(extn_value)
            .map_err(der_err)?
            .to_der()
            .map_err(der_err)?,
    );
    Ok(encode_sequence(&parts))
}

fn encode_x509_time(time: Timestamp) -> Result<Vec<u8>, KeyMaterialError> {
    let secs = u64::try_from(time.as_second()).map_err(|_| {
        KeyMaterialError::InvalidInput(
            "X.509 certificate timestamp must be non-negative".to_owned(),
        )
    })?;
    let dt = DerDateTime::from_unix_duration(Duration::from_secs(secs)).map_err(der_err)?;
    if dt.year() < 2050 {
        UtcTime::from_date_time(dt)
            .map_err(der_err)?
            .to_der()
            .map_err(der_err)
    } else {
        GeneralizedTime::from_date_time(dt)
            .to_der()
            .map_err(der_err)
    }
}

fn encode_sequence(body: &[u8]) -> Vec<u8> {
    encode_tlv(0x30, body)
}

fn encode_set(body: &[u8]) -> Vec<u8> {
    encode_tlv(0x31, body)
}

fn encode_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        let bytes = (len as u32).to_be_bytes();
        let first_nonzero = bytes.iter().position(|b| *b != 0).unwrap_or(3);
        let slice = &bytes[first_nonzero..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(body);
    out
}

fn der_err(error: der::Error) -> KeyMaterialError {
    KeyMaterialError::InvalidInput(format!("ASN.1 DER error: {error}"))
}

/// Extracts the subject Common Name (CN) from a PEM-encoded X.509 certificate.
pub(crate) fn extract_x509_cn(cert_pem: &str) -> Result<String, KeyMaterialError> {
    let (label, cert_der) = pem_rfc7468::decode_vec(cert_pem.as_bytes())
        .map_err(|error| KeyMaterialError::InvalidInput(format!("invalid cert PEM: {error}")))?;
    if label != "CERTIFICATE" {
        return Err(KeyMaterialError::InvalidInput(
            "expected CERTIFICATE PEM".to_owned(),
        ));
    }

    let tbs_bytes = read_tbs_certificate_bytes(&cert_der)?;
    let mut tbs = SliceReader::new(tbs_bytes).map_err(der_err)?;
    let _version: Option<ContextSpecific<u8>> =
        ContextSpecific::decode_explicit(&mut tbs, TagNumber(0)).map_err(der_err)?;
    let _serial: UintRef<'_> = tbs.decode().map_err(der_err)?;
    let _sig_alg: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let _issuer: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let _validity: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let subject: AnyRef<'_> = tbs.decode().map_err(der_err)?;

    let mut name_reader = SliceReader::new(subject.value()).map_err(der_err)?;
    while !name_reader.is_finished() {
        let rdn_set: SetOfVec<AnyRef<'_>> = name_reader.decode().map_err(der_err)?;
        for atv in rdn_set.into_vec() {
            let mut atv_reader = SliceReader::new(atv.value()).map_err(der_err)?;
            let oid: ObjectIdentifier = atv_reader.decode().map_err(der_err)?;
            let value: AnyRef<'_> = atv_reader.decode().map_err(der_err)?;
            if oid == OID_COMMON_NAME
                && let Ok(text) = std::str::from_utf8(value.value())
            {
                return Ok(text.to_owned());
            }
        }
    }

    Err(KeyMaterialError::InvalidInput(
        "certificate subject has no CN".to_owned(),
    ))
}

/// Extracts the `SubjectPublicKeyInfo` PEM and `notAfter` timestamp from a
/// PEM-encoded X.509 certificate without invoking OpenSSL.
pub(crate) fn extract_x509_spki_and_not_after(
    cert_pem: &str,
) -> Result<(String, Timestamp), KeyMaterialError> {
    let (label, cert_der) = pem_rfc7468::decode_vec(cert_pem.as_bytes())
        .map_err(|error| KeyMaterialError::InvalidInput(format!("invalid cert PEM: {error}")))?;
    if label != "CERTIFICATE" {
        return Err(KeyMaterialError::InvalidInput(
            "expected CERTIFICATE PEM".to_owned(),
        ));
    }

    let tbs_bytes = read_tbs_certificate_bytes(&cert_der)?;
    let mut tbs = SliceReader::new(tbs_bytes).map_err(der_err)?;
    let _version: Option<ContextSpecific<u8>> =
        ContextSpecific::decode_explicit(&mut tbs, TagNumber(0)).map_err(der_err)?;
    let _serial: UintRef<'_> = tbs.decode().map_err(der_err)?;
    let _sig_alg: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let _issuer: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let validity: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let _subject: AnyRef<'_> = tbs.decode().map_err(der_err)?;
    let spki: AnyRef<'_> = tbs.decode().map_err(der_err)?;

    let mut validity_reader = SliceReader::new(validity.value()).map_err(der_err)?;
    let _not_before: AnyRef<'_> = validity_reader.decode().map_err(der_err)?;
    let not_after: AnyRef<'_> = validity_reader.decode().map_err(der_err)?;
    let expiry = decode_x509_time(not_after)?;

    let spki_der = spki.to_der().map_err(der_err)?;
    let spki_pem = pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, &spki_der)
        .map_err(|error| internal_msg(format!("PEM encode failed: {error}")))?;

    Ok((spki_pem.trim().to_owned(), expiry))
}

fn read_tbs_certificate_bytes(cert_der: &[u8]) -> Result<&[u8], KeyMaterialError> {
    let mut outer = SliceReader::new(cert_der).map_err(der_err)?;
    let cert_seq: AnyRef<'_> = outer.decode().map_err(der_err)?;
    if cert_seq.tag() != Tag::Sequence {
        return Err(KeyMaterialError::InvalidInput(
            "certificate is not a SEQUENCE".to_owned(),
        ));
    }
    let mut cert_reader = SliceReader::new(cert_seq.value()).map_err(der_err)?;
    let tbs: AnyRef<'_> = cert_reader.decode().map_err(der_err)?;
    if tbs.tag() != Tag::Sequence {
        return Err(KeyMaterialError::InvalidInput(
            "tbsCertificate is not a SEQUENCE".to_owned(),
        ));
    }
    Ok(tbs.value())
}

fn decode_x509_time(any: AnyRef<'_>) -> Result<Timestamp, KeyMaterialError> {
    let dt = match any.tag() {
        Tag::UtcTime => {
            let utc = UtcTime::from_der(&any.to_der().map_err(der_err)?).map_err(der_err)?;
            utc.to_date_time()
        }
        Tag::GeneralizedTime => {
            let gen_time =
                GeneralizedTime::from_der(&any.to_der().map_err(der_err)?).map_err(der_err)?;
            gen_time.to_date_time()
        }
        _ => {
            return Err(KeyMaterialError::InvalidInput(
                "unsupported X.509 time tag".to_owned(),
            ));
        }
    };
    let secs = dt
        .to_system_time()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ok(Timestamp::from_second(secs).unwrap_or(Timestamp::MAX))
}
