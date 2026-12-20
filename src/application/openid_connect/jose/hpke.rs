use std::borrow::Cow;

use anyhow::anyhow;
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement,
    kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768, ML_KEM_1024},
    rand::SystemRandom,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use const_oid::ObjectIdentifier;
use der::{
    Decode, Reader, SliceReader,
    asn1::{OctetStringRef, UintRef},
};
use josekit::{
    JoseError,
    jwe::{JweAlgorithm, JweDecrypter, JweEncrypter, JweHeader},
};
use serde_json::{Map, Value, to_vec};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::domain::key::PublicJwk;

const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");
const OID_ML_KEM_768_X25519: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.62253.25722");

const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

const HPKE_MODE_BASE: u8 = 0x00;
const HPKE_KDF_SHAKE256: u16 = 0x0011;
const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;
const HPKE_NK: usize = 32;
const HPKE_NN: usize = 12;
const HPKE_NH: usize = 64;

const ML_KEM_768_PK_LEN: usize = 1184;
const ML_KEM_768_DK_LEN: usize = 2400;
const ML_KEM_768_CT_LEN: usize = 1088;
const ML_KEM_1024_PK_LEN: usize = 1568;
const ML_KEM_1024_DK_LEN: usize = 3168;
const ML_KEM_1024_CT_LEN: usize = 1568;
const X25519_KEY_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HpkeKem {
    MlKem768X25519,
    MlKem768,
    MlKem1024,
}

impl HpkeKem {
    const fn kem_id(self) -> u16 {
        match self {
            Self::MlKem768X25519 => 0x647a,
            Self::MlKem768 => 0x0041,
            Self::MlKem1024 => 0x0042,
        }
    }

    pub(super) const fn pk_len(self) -> usize {
        match self {
            Self::MlKem768X25519 => ML_KEM_768_PK_LEN + X25519_KEY_LEN,
            Self::MlKem768 => ML_KEM_768_PK_LEN,
            Self::MlKem1024 => ML_KEM_1024_PK_LEN,
        }
    }

    const fn sk_len(self) -> usize {
        match self {
            Self::MlKem768X25519 => ML_KEM_768_DK_LEN + X25519_KEY_LEN + X25519_KEY_LEN,
            Self::MlKem768 => ML_KEM_768_DK_LEN,
            Self::MlKem1024 => ML_KEM_1024_DK_LEN,
        }
    }

    const fn ct_len(self) -> usize {
        match self {
            Self::MlKem768X25519 => ML_KEM_768_CT_LEN + X25519_KEY_LEN,
            Self::MlKem768 => ML_KEM_768_CT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CT_LEN,
        }
    }

    const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlKem768X25519 => OID_ML_KEM_768_X25519,
            Self::MlKem768 => OID_ML_KEM_768,
            Self::MlKem1024 => OID_ML_KEM_1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HpkeSuite {
    Hpke9,
    Hpke9Ke,
    Hpke12,
    Hpke12Ke,
    Hpke13,
    Hpke13Ke,
}

impl HpkeSuite {
    pub(super) fn from_alg(alg: &str) -> Option<Self> {
        match alg {
            "HPKE-9" => Some(Self::Hpke9),
            "HPKE-9-KE" => Some(Self::Hpke9Ke),
            "HPKE-12" => Some(Self::Hpke12),
            "HPKE-12-KE" => Some(Self::Hpke12Ke),
            "HPKE-13" => Some(Self::Hpke13),
            "HPKE-13-KE" => Some(Self::Hpke13Ke),
            _ => None,
        }
    }

    pub(super) const fn alg_name(self) -> &'static str {
        match self {
            Self::Hpke9 => "HPKE-9",
            Self::Hpke9Ke => "HPKE-9-KE",
            Self::Hpke12 => "HPKE-12",
            Self::Hpke12Ke => "HPKE-12-KE",
            Self::Hpke13 => "HPKE-13",
            Self::Hpke13Ke => "HPKE-13-KE",
        }
    }

    pub(super) const fn is_integrated(self) -> bool {
        matches!(self, Self::Hpke9 | Self::Hpke12 | Self::Hpke13)
    }

    pub(super) const fn kem(self) -> HpkeKem {
        match self {
            Self::Hpke9 | Self::Hpke9Ke => HpkeKem::MlKem768X25519,
            Self::Hpke12 | Self::Hpke12Ke => HpkeKem::MlKem768,
            Self::Hpke13 | Self::Hpke13Ke => HpkeKem::MlKem1024,
        }
    }
}

/// HPKE `info` of a Key Encryption recipient: the `Recipient_structure` of
/// draft-ietf-jose-hpke-encrypt-22, Section 6.1, with empty
/// `recipient_extra_info`. It binds the encrypted CEK to the "enc" algorithm.
fn recipient_structure(content_encryption: &str) -> Vec<u8> {
    const LABEL: &[u8] = b"JOSE-HPKE rcpt";
    let mut info = Vec::with_capacity(LABEL.len() + 2 + content_encryption.len());
    info.extend_from_slice(LABEL);
    info.push(0xff);
    info.extend_from_slice(content_encryption.as_bytes());
    info.push(0xff);
    info
}

/// Pre-shared key mode (`psk_id`) is not supported: a JWE asking for it is
/// rejected rather than opened in base mode.
fn reject_psk(header: &JweHeader) -> Result<(), JoseError> {
    if header.claim("psk_id").is_some() {
        return Err(jwe_err(
            "HPKE pre-shared key mode (psk_id) is not supported",
        ));
    }
    Ok(())
}

fn jwe_err(msg: impl Into<String>) -> JoseError {
    JoseError::InvalidJweFormat(anyhow!(msg.into()))
}

fn jwk_err(msg: impl Into<String>) -> JoseError {
    JoseError::InvalidJwkFormat(anyhow!(msg.into()))
}

pub(super) fn extract_akp_encryption_pk(
    suite: HpkeSuite,
    jwk: &PublicJwk,
) -> Result<Vec<u8>, JoseError> {
    let PublicJwk::Akp {
        key_use,
        alg,
        pub_key,
        ..
    } = jwk
    else {
        return Err(jwk_err("HPKE encryption requires an AKP JWK"));
    };
    if key_use.as_deref().is_some_and(|value| value != "enc") {
        return Err(jwk_err("AKP JWK use must be 'enc' for HPKE encryption"));
    }
    if alg != suite.alg_name() {
        return Err(jwk_err(format!(
            "AKP JWK alg '{alg}' does not match '{}'",
            suite.alg_name()
        )));
    }
    let pk = URL_SAFE_NO_PAD
        .decode(pub_key)
        .map_err(|error| jwk_err(format!("invalid AKP pub base64url: {error}")))?;
    if pk.len() != suite.kem().pk_len() {
        return Err(jwk_err(format!(
            "invalid {} public key length: expected {}, got {}",
            suite.alg_name(),
            suite.kem().pk_len(),
            pk.len()
        )));
    }
    Ok(pk)
}

pub fn validate_encryption_public_jwk(alg: &str, jwk: &PublicJwk) -> Result<(), JoseError> {
    let suite = HpkeSuite::from_alg(alg)
        .ok_or_else(|| jwe_err(format!("unsupported HPKE JWE alg: {alg}")))?;
    extract_akp_encryption_pk(suite, jwk).map(|_| ())
}

fn parse_kem_pkcs8_pem(kem: HpkeKem, private_key_pem: &[u8]) -> Result<Vec<u8>, JoseError> {
    let (label, der_bytes) = pem_rfc7468::decode_vec(private_key_pem)
        .map_err(|error| jwe_err(format!("invalid KEM private key PEM: {error}")))?;
    if label != "PRIVATE KEY" {
        return Err(jwe_err("expected PKCS#8 PRIVATE KEY PEM"));
    }
    let mut reader = SliceReader::new(&der_bytes)
        .map_err(|error| jwe_err(format!("invalid PKCS#8 DER: {error}")))?;
    let sk_bytes = reader
        .sequence(|seq| {
            let _version = UintRef::decode(seq)?;
            let oid = seq.sequence(|alg_id| {
                let oid = ObjectIdentifier::decode(alg_id)?;
                Ok::<_, der::Error>(oid)
            })?;
            if oid != kem.oid() {
                return Err(der::Error::new(
                    der::ErrorKind::OidMalformed,
                    seq.position(),
                ));
            }
            let private_key: &OctetStringRef = seq.decode()?;
            Ok(private_key.as_bytes().to_vec())
        })
        .map_err(|error| jwe_err(format!("invalid PKCS#8 KEM private key: {error}")))?;

    if sk_bytes.len() != kem.sk_len() {
        return Err(jwe_err(format!(
            "invalid KEM private key length: expected {}, got {}",
            kem.sk_len(),
            sk_bytes.len()
        )));
    }
    Ok(sk_bytes)
}

fn kem_encap(kem: HpkeKem, pk: &[u8]) -> Result<(Vec<u8>, [u8; 32]), JoseError> {
    if pk.len() != kem.pk_len() {
        return Err(jwe_err("invalid KEM public key length"));
    }
    match kem {
        HpkeKem::MlKem768 => {
            let ek = EncapsulationKey::new(&ML_KEM_768, pk)
                .map_err(|_| jwe_err("invalid ML-KEM-768 public key"))?;
            let (ct, ss) = ek
                .encapsulate()
                .map_err(|_| jwe_err("ML-KEM-768 encapsulation failed"))?;
            let ss_arr: [u8; 32] = ss
                .as_ref()
                .try_into()
                .map_err(|_| jwe_err("unexpected ML-KEM-768 shared secret length"))?;
            Ok((ct.as_ref().to_vec(), ss_arr))
        }
        HpkeKem::MlKem1024 => {
            let ek = EncapsulationKey::new(&ML_KEM_1024, pk)
                .map_err(|_| jwe_err("invalid ML-KEM-1024 public key"))?;
            let (ct, ss) = ek
                .encapsulate()
                .map_err(|_| jwe_err("ML-KEM-1024 encapsulation failed"))?;
            let ss_arr: [u8; 32] = ss
                .as_ref()
                .try_into()
                .map_err(|_| jwe_err("unexpected ML-KEM-1024 shared secret length"))?;
            Ok((ct.as_ref().to_vec(), ss_arr))
        }
        HpkeKem::MlKem768X25519 => {
            let (pk_m, pk_x) = pk.split_at(ML_KEM_768_PK_LEN);
            let ek_m = EncapsulationKey::new(&ML_KEM_768, pk_m)
                .map_err(|_| jwe_err("invalid MLKEM768-X25519 ML-KEM public key"))?;
            let (ct_m, ss_m) = ek_m
                .encapsulate()
                .map_err(|_| jwe_err("MLKEM768-X25519 ML-KEM encapsulation failed"))?;

            let rng = SystemRandom::new();
            let ek_x = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)
                .map_err(|_| jwe_err("X25519 ephemeral keygen failed"))?;
            let ct_x = ek_x
                .compute_public_key()
                .map_err(|_| jwe_err("X25519 public key computation failed"))?;
            let peer_pk_x = agreement::UnparsedPublicKey::new(&agreement::X25519, pk_x);

            let ss = agreement::agree_ephemeral(
                ek_x,
                peer_pk_x,
                jwe_err("X25519 agreement failed"),
                |ss_x| {
                    let mut hasher = Sha3_256::new();
                    Digest::update(&mut hasher, ss_m.as_ref());
                    Digest::update(&mut hasher, ss_x);
                    Digest::update(&mut hasher, ct_x.as_ref());
                    Digest::update(&mut hasher, pk_x);
                    Digest::update(&mut hasher, XWING_LABEL);
                    let digest = hasher.finalize();
                    let ss_arr: [u8; 32] = digest.into();
                    Ok(ss_arr)
                },
            )?;

            let mut ct = Vec::with_capacity(kem.ct_len());
            ct.extend_from_slice(ct_m.as_ref());
            ct.extend_from_slice(ct_x.as_ref());
            Ok((ct, ss))
        }
    }
}

fn kem_decap(kem: HpkeKem, sk: &[u8], ct: &[u8]) -> Result<[u8; 32], JoseError> {
    if sk.len() != kem.sk_len() || ct.len() != kem.ct_len() {
        return Err(jwe_err("invalid KEM private key or ciphertext length"));
    }
    match kem {
        HpkeKem::MlKem768 => {
            let dk = DecapsulationKey::new(&ML_KEM_768, sk)
                .map_err(|_| jwe_err("invalid ML-KEM-768 private key"))?;
            let ss = dk
                .decapsulate(Ciphertext::from(ct))
                .map_err(|_| jwe_err("ML-KEM-768 decapsulation failed"))?;
            ss.as_ref()
                .try_into()
                .map_err(|_| jwe_err("unexpected ML-KEM-768 shared secret length"))
        }
        HpkeKem::MlKem1024 => {
            let dk = DecapsulationKey::new(&ML_KEM_1024, sk)
                .map_err(|_| jwe_err("invalid ML-KEM-1024 private key"))?;
            let ss = dk
                .decapsulate(Ciphertext::from(ct))
                .map_err(|_| jwe_err("ML-KEM-1024 decapsulation failed"))?;
            ss.as_ref()
                .try_into()
                .map_err(|_| jwe_err("unexpected ML-KEM-1024 shared secret length"))
        }
        HpkeKem::MlKem768X25519 => {
            let dk_m = &sk[..ML_KEM_768_DK_LEN];
            let sk_x = &sk[ML_KEM_768_DK_LEN..ML_KEM_768_DK_LEN + X25519_KEY_LEN];
            let pk_x = &sk[ML_KEM_768_DK_LEN + X25519_KEY_LEN..];
            let (ct_m, ct_x) = ct.split_at(ML_KEM_768_CT_LEN);

            let dk = DecapsulationKey::new(&ML_KEM_768, dk_m)
                .map_err(|_| jwe_err("invalid MLKEM768-X25519 ML-KEM private key"))?;
            let ss_m = dk
                .decapsulate(Ciphertext::from(ct_m))
                .map_err(|_| jwe_err("MLKEM768-X25519 ML-KEM decapsulation failed"))?;

            let priv_x = agreement::PrivateKey::from_private_key(&agreement::X25519, sk_x)
                .map_err(|_| jwe_err("invalid MLKEM768-X25519 X25519 private key"))?;
            let peer_ct_x = agreement::UnparsedPublicKey::new(&agreement::X25519, ct_x);

            agreement::agree(
                &priv_x,
                peer_ct_x,
                jwe_err("X25519 agreement failed"),
                |ss_x| {
                    let mut hasher = Sha3_256::new();
                    Digest::update(&mut hasher, ss_m.as_ref());
                    Digest::update(&mut hasher, ss_x);
                    Digest::update(&mut hasher, ct_x);
                    Digest::update(&mut hasher, pk_x);
                    Digest::update(&mut hasher, XWING_LABEL);
                    let digest = hasher.finalize();
                    let ss_arr: [u8; 32] = digest.into();
                    Ok(ss_arr)
                },
            )
        }
    }
}

fn suite_id(kem: HpkeKem) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[0..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&kem.kem_id().to_be_bytes());
    id[6..8].copy_from_slice(&HPKE_KDF_SHAKE256.to_be_bytes());
    id[8..10].copy_from_slice(&HPKE_AEAD_AES_256_GCM.to_be_bytes());
    id
}

fn labeled_derive_shake256(
    suite: &[u8; 10],
    ikm: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), JoseError> {
    let label_len = u16::try_from(label.len()).map_err(|_| jwe_err("HPKE label too long"))?;
    let out_len = u16::try_from(out.len()).map_err(|_| jwe_err("HPKE output length too long"))?;

    let mut hasher = Shake256::default();
    hasher.update(ikm);
    hasher.update(b"HPKE-v1");
    hasher.update(suite);
    hasher.update(&label_len.to_be_bytes());
    hasher.update(label);
    hasher.update(&out_len.to_be_bytes());
    hasher.update(context);
    let mut reader = hasher.finalize_xof();
    reader.read(out);
    Ok(())
}

fn derive_base_key_and_nonce(
    kem: HpkeKem,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<([u8; HPKE_NK], [u8; HPKE_NN]), JoseError> {
    let suite = suite_id(kem);
    let ss_len = u16::try_from(shared_secret.len()).map_err(|_| jwe_err("invalid ss len"))?;
    let info_len = u16::try_from(info.len()).map_err(|_| jwe_err("HPKE info too long"))?;

    // One-stage KDF CombineSecrets(mode=0x00, shared_secret, info, psk=b"", psk_id=b"")
    let mut secrets = Vec::with_capacity(2 + 2 + shared_secret.len());
    secrets.extend_from_slice(&0u16.to_be_bytes()); // lengthPrefixed(b"")
    secrets.extend_from_slice(&ss_len.to_be_bytes());
    secrets.extend_from_slice(shared_secret);

    let mut context = Vec::with_capacity(1 + 2 + 2 + info.len());
    context.push(HPKE_MODE_BASE);
    context.extend_from_slice(&0u16.to_be_bytes()); // lengthPrefixed(b"")
    context.extend_from_slice(&info_len.to_be_bytes());
    context.extend_from_slice(info);

    let mut secret = [0u8; HPKE_NK + HPKE_NN + HPKE_NH];
    labeled_derive_shake256(&suite, &secrets, b"secret", &context, &mut secret)?;

    let mut key = [0u8; HPKE_NK];
    let mut nonce = [0u8; HPKE_NN];
    key.copy_from_slice(&secret[..HPKE_NK]);
    nonce.copy_from_slice(&secret[HPKE_NK..HPKE_NK + HPKE_NN]);
    Ok((key, nonce))
}

fn hpke_seal_base(
    kem: HpkeKem,
    pk: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), JoseError> {
    let (enc_key, ss) = kem_encap(kem, pk)?;
    let (key_bytes, nonce_bytes) = derive_base_key_and_nonce(kem, &ss, info)?;

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| jwe_err("AES-256-GCM key init failed"))?;
    let aead_key = LessSafeKey::new(unbound);
    let mut buf = plaintext.to_vec();
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| jwe_err("HPKE AEAD seal failed"))?;
    Ok((enc_key, buf))
}

fn hpke_open_base(
    kem: HpkeKem,
    sk: &[u8],
    enc_key: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, JoseError> {
    let ss = kem_decap(kem, sk, enc_key)?;
    let (key_bytes, nonce_bytes) = derive_base_key_and_nonce(kem, &ss, info)?;

    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| jwe_err("AES-256-GCM key init failed"))?;
    let aead_key = LessSafeKey::new(unbound);
    let mut buf = ciphertext.to_vec();
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| jwe_err("HPKE AEAD open failed"))?;
    Ok(plaintext.to_vec())
}

/// Integrated Encryption (draft-ietf-jose-hpke-encrypt-22, Section 5): the
/// header carries no "enc" and no "ek", the encapsulated secret is the JWE
/// Encrypted Key, the IV and tag are empty, and the HPKE aad is the encoded
/// protected header.
pub(super) fn encrypt_hpke_integrated(
    plaintext: &[u8],
    public_jwk: &PublicJwk,
    suite: HpkeSuite,
    content_type: Option<&str>,
) -> Result<String, JoseError> {
    if !suite.is_integrated() {
        return Err(jwe_err("integrated encryption requires HPKE-9/12/13"));
    }
    let pk = extract_akp_encryption_pk(suite, public_jwk)?;

    let mut header_map = Map::new();
    header_map.insert("alg".to_owned(), Value::String(suite.alg_name().to_owned()));
    if let Some(kid) = public_jwk.key_id() {
        header_map.insert("kid".to_owned(), Value::String(kid.to_owned()));
    }
    if let Some(cty) = content_type {
        header_map.insert("cty".to_owned(), Value::String(cty.to_owned()));
    }
    let header_json = to_vec(&header_map)
        .map_err(|error| jwe_err(format!("header serialize failed: {error}")))?;
    let encoded_header = URL_SAFE_NO_PAD.encode(&header_json);

    let (enc_key, ct) =
        hpke_seal_base(suite.kem(), &pk, b"", encoded_header.as_bytes(), plaintext)?;

    Ok(format!(
        "{encoded_header}.{}..{}.",
        URL_SAFE_NO_PAD.encode(enc_key),
        URL_SAFE_NO_PAD.encode(ct),
    ))
}

pub(super) fn decrypt_hpke_integrated(
    compact: &str,
    private_key_pem: &[u8],
    suite: HpkeSuite,
) -> Result<(Vec<u8>, JweHeader), JoseError> {
    if !suite.is_integrated() {
        return Err(jwe_err("integrated decryption requires HPKE-9/12/13"));
    }
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 5 {
        return Err(jwe_err("invalid JWE compact serialization"));
    }
    if !parts[2].is_empty() || !parts[4].is_empty() {
        return Err(jwe_err(
            "HPKE integrated JWE must have empty IV and authentication tag",
        ));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|error| jwe_err(format!("invalid JWE protected header base64url: {error}")))?;
    let header = JweHeader::from_bytes(&header_bytes)?;
    if header.algorithm() != Some(suite.alg_name()) {
        return Err(jwe_err("JWE header alg does not match expected HPKE suite"));
    }
    // Section 7.2, step 18; and Section 5: no "ek" either.
    if header.content_encryption().is_some() {
        return Err(jwe_err(
            "HPKE Integrated Encryption JWE must not carry \"enc\"",
        ));
    }
    if header.claim("ek").is_some() {
        return Err(jwe_err(
            "HPKE Integrated Encryption JWE must not carry \"ek\"",
        ));
    }
    reject_psk(&header)?;

    let enc_key = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|error| jwe_err(format!("invalid JWE encrypted_key base64url: {error}")))?;
    let ct = URL_SAFE_NO_PAD
        .decode(parts[3])
        .map_err(|error| jwe_err(format!("invalid JWE ciphertext base64url: {error}")))?;

    let sk = parse_kem_pkcs8_pem(suite.kem(), private_key_pem)?;
    let plaintext = hpke_open_base(suite.kem(), &sk, &enc_key, b"", parts[0].as_bytes(), &ct)?;
    Ok((plaintext, header))
}

#[derive(Debug, Clone)]
struct HpkeJweAlg(HpkeSuite);

impl JweAlgorithm for HpkeJweAlg {
    fn name(&self) -> &str {
        self.0.alg_name()
    }

    fn box_clone(&self) -> Box<dyn JweAlgorithm> {
        Box::new(self.clone())
    }
}

#[derive(Debug, Clone)]
pub(super) struct HpkeKeyEncrypter {
    alg: HpkeJweAlg,
    pk: Vec<u8>,
}

impl HpkeKeyEncrypter {
    pub(super) fn from_public_jwk(suite: HpkeSuite, jwk: &PublicJwk) -> Result<Self, JoseError> {
        if suite.is_integrated() {
            return Err(jwe_err("key encryption requires HPKE-*-KE"));
        }
        let pk = extract_akp_encryption_pk(suite, jwk)?;
        Ok(Self {
            alg: HpkeJweAlg(suite),
            pk,
        })
    }
}

impl JweEncrypter for HpkeKeyEncrypter {
    fn algorithm(&self) -> &dyn JweAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn compute_content_encryption_key(
        &self,
        _ciphersuite: &dyn josekit::jwe::JweContentEncryption,
        _in_header: &JweHeader,
        _out_header: &mut JweHeader,
    ) -> Result<Option<Cow<'_, [u8]>>, JoseError> {
        Ok(None)
    }

    fn encrypt(
        &self,
        key: &[u8],
        in_header: &JweHeader,
        out_header: &mut JweHeader,
    ) -> Result<Option<Vec<u8>>, JoseError> {
        let content_encryption = in_header
            .content_encryption()
            .ok_or_else(|| jwe_err("HPKE Key Encryption requires \"enc\""))?;
        let (enc_key, encrypted_cek) = hpke_seal_base(
            self.alg.0.kem(),
            &self.pk,
            &recipient_structure(content_encryption),
            b"",
            key,
        )?;
        out_header
            .set_claim("ek", Some(Value::String(URL_SAFE_NO_PAD.encode(enc_key))))
            .map_err(|error| jwe_err(format!("failed to set HPKE ek header: {error}")))?;
        Ok(Some(encrypted_cek))
    }

    fn box_clone(&self) -> Box<dyn JweEncrypter> {
        Box::new(self.clone())
    }
}

#[derive(Debug, Clone)]
pub(super) struct HpkeKeyDecrypter {
    alg: HpkeJweAlg,
    sk: Vec<u8>,
}

impl HpkeKeyDecrypter {
    pub(super) fn from_pem(suite: HpkeSuite, private_key_pem: &[u8]) -> Result<Self, JoseError> {
        if suite.is_integrated() {
            return Err(jwe_err("key decryption requires HPKE-*-KE"));
        }
        let sk = parse_kem_pkcs8_pem(suite.kem(), private_key_pem)?;
        Ok(Self {
            alg: HpkeJweAlg(suite),
            sk,
        })
    }
}

impl JweDecrypter for HpkeKeyDecrypter {
    fn algorithm(&self) -> &dyn JweAlgorithm {
        &self.alg
    }

    fn key_id(&self) -> Option<&str> {
        None
    }

    fn decrypt(
        &self,
        data: Option<&[u8]>,
        ciphersuite: &dyn josekit::jwe::JweContentEncryption,
        header: &JweHeader,
    ) -> Result<Cow<'_, [u8]>, JoseError> {
        let encrypted_cek = data.ok_or_else(|| jwe_err("missing JWE encrypted_key"))?;
        reject_psk(header)?;
        let content_encryption = header
            .content_encryption()
            .ok_or_else(|| jwe_err("HPKE Key Encryption requires \"enc\""))?;
        let ek_b64 = header
            .claim("ek")
            .and_then(Value::as_str)
            .ok_or_else(|| jwe_err("missing HPKE 'ek' header parameter"))?;
        let enc_key = URL_SAFE_NO_PAD
            .decode(ek_b64)
            .map_err(|error| jwe_err(format!("invalid HPKE 'ek' base64url: {error}")))?;
        let cek = hpke_open_base(
            self.alg.0.kem(),
            &self.sk,
            &enc_key,
            &recipient_structure(content_encryption),
            b"",
            encrypted_cek,
        )?;
        let expected_len = ciphersuite.key_len();
        if cek.len() != expected_len {
            return Err(jwe_err(format!(
                "decrypted CEK length {} does not match expected {expected_len}",
                cek.len()
            )));
        }
        Ok(Cow::Owned(cek))
    }

    fn box_clone(&self) -> Box<dyn JweDecrypter> {
        Box::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use super::{HpkeSuite, decrypt_hpke_integrated, recipient_structure};

    #[test]
    fn recipient_structure_matches_the_draft_example() {
        // draft-ietf-jose-hpke-encrypt-22, Section 6.1: "A128GCM" with empty
        // recipient_extra_info.
        let hex: String = recipient_structure("A128GCM")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex, "4a4f53452d48504b452072637074ff4131323847434dff");
    }

    #[test]
    fn integrated_decryption_rejects_enc_ek_and_psk_id_before_opening() {
        for header in [
            r#"{"alg":"HPKE-12","enc":"int"}"#,
            r#"{"alg":"HPKE-12","enc":"A256GCM"}"#,
            r#"{"alg":"HPKE-12","ek":"AQAB"}"#,
            r#"{"alg":"HPKE-12","psk_id":"AQAB"}"#,
        ] {
            let compact = format!("{}.AQAB..AQAB.", URL_SAFE_NO_PAD.encode(header));
            let error = decrypt_hpke_integrated(&compact, b"not a key", HpkeSuite::Hpke12)
                .expect_err(header);
            let message = error.to_string();
            assert!(
                message.contains("must not carry") || message.contains("psk_id"),
                "{header}: {message}"
            );
        }
    }
}
