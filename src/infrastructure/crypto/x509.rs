//! Self-signed X.509 v3 certificates and the few certificate fields we read,
//! encoded and parsed as plain DER.
//!
//! Nothing here signs or hashes with a cryptographic backend: the caller
//! supplies the subject public key, the signature algorithm and a function
//! that signs the to-be-signed bytes, so any signing backend can build on it.

use std::time::{Duration, UNIX_EPOCH};

use const_oid::ObjectIdentifier;
use der::{
    AnyRef, DateTime as DerDateTime, Decode, Encode, Reader, SliceReader, Tag, TagMode, TagNumber,
    Tagged,
    asn1::{
        BitStringRef, ContextSpecific, ContextSpecificRef, GeneralizedTime, Ia5StringRef, Null,
        OctetStringRef, SetOfVec, UintRef, UtcTime, Utf8StringRef,
    },
};
use identity_domain::key::generator::KeyMaterialError;
use jiff::Timestamp;
use pem_rfc7468::LineEnding;
use rand::{RngExt, rng};
use sha1::{Digest, Sha1};

const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

/// The `keyUsage` bits a self-signed certificate asserts. Every certificate
/// we issue signs; RSA keys add keyEncipherment and EC keys keyAgreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyUsage {
    /// digitalSignature only.
    DigitalSignature,
    /// digitalSignature and keyEncipherment.
    KeyEncipherment,
    /// digitalSignature and keyAgreement.
    KeyAgreement,
}

impl KeyUsage {
    /// The KeyUsage BIT STRING as (unused bits, first byte): digitalSignature is
    /// bit 0, keyEncipherment bit 2 and keyAgreement bit 4 (RFC 5280 §4.2.1.3).
    fn bits(self) -> (u8, u8) {
        match self {
            Self::DigitalSignature => (7, 0x80),
            Self::KeyEncipherment => (5, 0xa0),
            Self::KeyAgreement => (3, 0x88),
        }
    }
}

/// What a self-signed certificate states about its key.
pub(super) struct SelfSignedCertificate<'a> {
    pub dns_name: &'a str,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    /// DER `SubjectPublicKeyInfo` of the signing key.
    pub spki_der: &'a [u8],
    /// DER `AlgorithmIdentifier` of the certificate signature.
    pub signature_algorithm_der: &'a [u8],
    pub key_usage: KeyUsage,
}

/// Builds and signs a self-signed certificate, returned as PEM. `sign` gets the
/// DER `tbsCertificate` and returns the signature value as X.509 carries it
/// (DER `Ecdsa-Sig-Value` for ECDSA, raw bytes otherwise).
pub(super) fn self_signed_certificate(
    certificate: &SelfSignedCertificate<'_>,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, KeyMaterialError>,
) -> Result<String, KeyMaterialError> {
    if certificate.not_after <= certificate.not_before {
        return Err(KeyMaterialError::InvalidInput(
            "certificate not_after must be after not_before".to_owned(),
        ));
    }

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
    let cn_val_der = Utf8StringRef::new(certificate.dns_name)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let atv_der = encode_sequence(&[cn_oid_der, cn_val_der].concat());
    let name_der = encode_sequence(&encode_set(&atv_der));

    let validity_der = encode_sequence(
        &[
            encode_x509_time(certificate.not_before)?,
            encode_x509_time(certificate.not_after)?,
        ]
        .concat(),
    );

    let extensions_der = encode_extensions(
        &subject_public_key_bits(certificate.spki_der)?,
        certificate.dns_name,
        certificate.key_usage,
    )?;

    let tbs_der = encode_sequence(
        &[
            version_der,
            serial_der,
            certificate.signature_algorithm_der.to_vec(),
            name_der.clone(),
            validity_der,
            name_der,
            certificate.spki_der.to_vec(),
            extensions_der,
        ]
        .concat(),
    );

    let signature = sign(&tbs_der)?;
    let signature_der = BitStringRef::from_bytes(&signature)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;

    let cert_der = encode_sequence(
        &[
            tbs_der,
            certificate.signature_algorithm_der.to_vec(),
            signature_der,
        ]
        .concat(),
    );
    pem_rfc7468::encode_string("CERTIFICATE", LineEnding::LF, &cert_der)
        .map_err(|error| internal_msg(format!("PEM encode failed: {error}")))
}

/// DER `AlgorithmIdentifier` for `oid`, with NULL parameters when `null_parameters`
/// (the RSA PKCS #1 v1.5 signatures) and absent parameters otherwise.
pub(super) fn algorithm_identifier(
    oid: ObjectIdentifier,
    null_parameters: bool,
) -> Result<Vec<u8>, KeyMaterialError> {
    let mut body = oid.to_der().map_err(der_err)?;
    if null_parameters {
        body.extend(Null.to_der().map_err(der_err)?);
    }
    Ok(encode_sequence(&body))
}

/// The `AlgorithmIdentifier` inside a DER `SubjectPublicKeyInfo`: an RSASSA-PSS
/// key's parameters are also the certificate's signature parameters (RFC 4055).
pub(super) fn spki_algorithm_identifier(spki_der: &[u8]) -> Result<Vec<u8>, KeyMaterialError> {
    let mut spki = SliceReader::new(spki_sequence_body(spki_der)?).map_err(der_err)?;
    let algorithm: AnyRef<'_> = spki.decode().map_err(der_err)?;
    algorithm.to_der().map_err(der_err)
}

/// Converts a fixed-width `r || s` ECDSA signature (as JWS uses it) to the DER
/// `Ecdsa-Sig-Value` X.509 expects (RFC 5480 §2.2.3).
pub(super) fn ecdsa_signature_der(raw: &[u8]) -> Result<Vec<u8>, KeyMaterialError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(internal_msg("malformed ECDSA signature"));
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let r = UintRef::new(r)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let s = UintRef::new(s)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    Ok(encode_sequence(&[r, s].concat()))
}

/// Decodes a PEM certificate to DER.
pub(crate) fn certificate_der(cert_pem: &str) -> Result<Vec<u8>, KeyMaterialError> {
    let (label, cert_der) = pem_rfc7468::decode_vec(cert_pem.trim().as_bytes())
        .map_err(|error| KeyMaterialError::InvalidInput(format!("invalid cert PEM: {error}")))?;
    if label != "CERTIFICATE" {
        return Err(KeyMaterialError::InvalidInput(
            "expected CERTIFICATE PEM".to_owned(),
        ));
    }
    Ok(cert_der)
}

/// Extracts the subject Common Name (CN) from a PEM-encoded X.509 certificate.
pub(crate) fn extract_x509_cn(cert_pem: &str) -> Result<String, KeyMaterialError> {
    let cert_der = certificate_der(cert_pem)?;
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
/// PEM-encoded X.509 certificate.
pub(crate) fn extract_x509_spki_and_not_after(
    cert_pem: &str,
) -> Result<(String, Timestamp), KeyMaterialError> {
    let cert_der = certificate_der(cert_pem)?;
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

fn spki_sequence_body(spki_der: &[u8]) -> Result<&[u8], KeyMaterialError> {
    let mut reader = SliceReader::new(spki_der).map_err(der_err)?;
    let spki: AnyRef<'_> = reader.decode().map_err(der_err)?;
    if spki.tag() != Tag::Sequence {
        return Err(KeyMaterialError::InvalidInput(
            "SubjectPublicKeyInfo is not a SEQUENCE".to_owned(),
        ));
    }
    Ok(spki.value())
}

/// The `subjectPublicKey` BIT STRING contents, which the key identifier hashes
/// (RFC 5280 §4.2.1.2, method 1).
fn subject_public_key_bits(spki_der: &[u8]) -> Result<Vec<u8>, KeyMaterialError> {
    let mut spki = SliceReader::new(spki_sequence_body(spki_der)?).map_err(der_err)?;
    let _algorithm: AnyRef<'_> = spki.decode().map_err(der_err)?;
    let key: BitStringRef<'_> = spki.decode().map_err(der_err)?;
    key.as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| internal_msg("subjectPublicKey has unused bits"))
}

fn encode_extensions(
    public_key_bits: &[u8],
    dns_name: &str,
    key_usage: KeyUsage,
) -> Result<Vec<u8>, KeyMaterialError> {
    // BasicConstraints (critical, cA absent = end entity)
    let bc = encode_extension(OID_BASIC_CONSTRAINTS, true, &encode_sequence(&[]))?;

    let (unused_bits, usage) = key_usage.bits();
    let ku_bits = BitStringRef::new(unused_bits, &[usage])
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let ku = encode_extension(OID_KEY_USAGE, true, &ku_bits)?;

    let ski_digest = Sha1::digest(public_key_bits);
    let ski_val = OctetStringRef::new(&ski_digest)
        .map_err(der_err)?
        .to_der()
        .map_err(der_err)?;
    let ski = encode_extension(OID_SUBJECT_KEY_IDENTIFIER, false, &ski_val)?;

    // SubjectAlternativeName: SEQUENCE { [2] IMPLICIT IA5String dNSName }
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

/// UTCTime through 2049, GeneralizedTime from 2050 (RFC 5280 §4.1.2.5).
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

fn der_err(error: der::Error) -> KeyMaterialError {
    KeyMaterialError::InvalidInput(format!("ASN.1 DER error: {error}"))
}

fn internal_msg(message: impl Into<String>) -> KeyMaterialError {
    KeyMaterialError::Internal(message.into().into())
}

/// The parts of a `PUBLIC KEY` PEM (SubjectPublicKeyInfo) that tell a key's
/// type.
pub(super) struct PublicKeyInfo {
    pub algorithm: ObjectIdentifier,
    pub parameters: Option<der::asn1::Any>,
    pub public_key: Vec<u8>,
}

pub(super) fn parse_public_key_pem(public_key_pem: &str) -> Option<PublicKeyInfo> {
    let (label, der) = pem_rfc7468::decode_vec(public_key_pem.as_bytes()).ok()?;
    if label != "PUBLIC KEY" {
        return None;
    }
    let mut reader = SliceReader::new(&der).ok()?;
    let info = reader
        .sequence(|spki| {
            let (algorithm, parameters) = spki.sequence(|identifier| {
                let algorithm = ObjectIdentifier::decode(identifier)?;
                let parameters = if identifier.is_finished() {
                    None
                } else {
                    Some(der::asn1::Any::decode(identifier)?)
                };
                Ok::<_, der::Error>((algorithm, parameters))
            })?;
            let public_key = der::asn1::BitString::decode(spki)?;
            Ok::<_, der::Error>(PublicKeyInfo {
                algorithm,
                parameters,
                public_key: public_key
                    .as_bytes()
                    .ok_or_else(|| der::Tag::BitString.value_error())?
                    .to_vec(),
            })
        })
        .ok()?;
    reader.is_finished().then_some(info)
}
