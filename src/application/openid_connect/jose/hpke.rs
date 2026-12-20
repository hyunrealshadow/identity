use std::{borrow::Cow, sync::Arc};

use anyhow::anyhow;
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use josekit::{
    JoseError,
    jwe::{JweAlgorithm, JweDecrypter, JweEncrypter, JweHeader},
};
use serde_json::{Map, Value, to_vec};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::{
    domain::key::PublicJwk,
    key::kem::{KemKind, KemPrivateKey, encapsulate},
};
use zeroize::Zeroizing;

const HPKE_MODE_BASE: u8 = 0x00;
const HPKE_KDF_SHAKE256: u16 = 0x0011;
const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;
const HPKE_NK: usize = 32;
const HPKE_NN: usize = 12;
const HPKE_NH: usize = 64;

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
        self.kem_kind().public_key_len()
    }

    const fn ct_len(self) -> usize {
        self.kem_kind().ciphertext_len()
    }

    const fn kem_kind(self) -> KemKind {
        match self {
            Self::MlKem768X25519 => KemKind::XWing,
            Self::MlKem768 => KemKind::MlKem768,
            Self::MlKem1024 => KemKind::MlKem1024,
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

/// The private key of `kem` in `private_key_pem`, a PKCS#8 seed.
fn open_private_key(kem: HpkeKem, private_key_pem: &[u8]) -> Result<KemPrivateKey, JoseError> {
    let pem =
        std::str::from_utf8(private_key_pem).map_err(|_| jwe_err("invalid KEM private key PEM"))?;
    let key = KemPrivateKey::from_pkcs8_pem(pem)
        .map_err(|error| jwe_err(format!("invalid KEM private key: {error}")))?;
    if key.kind() != kem.kem_kind() {
        return Err(jwe_err("KEM private key does not match the HPKE suite"));
    }
    Ok(key)
}

fn kem_encap(kem: HpkeKem, pk: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), JoseError> {
    encapsulate(kem.kem_kind(), pk).map_err(|error| jwe_err(format!("HPKE encapsulation: {error}")))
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
    sk: &KemPrivateKey,
    enc_key: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, JoseError> {
    if enc_key.len() != kem.ct_len() {
        return Err(jwe_err("invalid HPKE encapsulated secret length"));
    }
    let ss = sk
        .decapsulate(enc_key)
        .map_err(|_| jwe_err("HPKE decapsulation failed"))?;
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

    let sk = open_private_key(suite.kem(), private_key_pem)?;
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
    sk: Arc<KemPrivateKey>,
}

impl HpkeKeyDecrypter {
    pub(super) fn from_pem(suite: HpkeSuite, private_key_pem: &[u8]) -> Result<Self, JoseError> {
        if suite.is_integrated() {
            return Err(jwe_err("key decryption requires HPKE-*-KE"));
        }
        let sk = Arc::new(open_private_key(suite.kem(), private_key_pem)?);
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

#[cfg(test)]
mod interop_tests {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::Deserialize;

    use crate::{
        key::kem::{KemKind, KemPrivateKey},
        openid_connect::jose::decrypt_compact_with_private_pem,
    };

    /// The ML-KEM-768, ML-KEM-1024 and X-Wing examples of
    /// draft-ietf-jose-hpke-pq-pqt, from the draft's repository
    /// (github.com/panva/draft-jose-hpke-pq-pqt, `examples/jose-vectors.json`).
    const VECTORS: &str = include_str!("testdata/hpke-pq-vectors.json");
    /// The plaintext of every example, from RFC 7520.
    const PLAINTEXT: &str = "You can trust us to stick with you through thick and thin\u{2013}to the \
        bitter end. And you can trust us to keep any secret of yours\u{2013}closer than you keep it \
        yourself. But you cannot trust us to let you face trouble alone, and go off without a word. \
        We are your friends, Frodo.";

    #[derive(Deserialize)]
    struct Vector {
        alg: String,
        #[serde(rename = "pub")]
        public_key: String,
        #[serde(rename = "priv")]
        private_key: String,
        compact: String,
    }

    fn kind(alg: &str) -> KemKind {
        match alg.trim_end_matches("-KE") {
            "HPKE-9" => KemKind::XWing,
            "HPKE-12" => KemKind::MlKem768,
            "HPKE-13" => KemKind::MlKem1024,
            other => panic!("unexpected vector {other}"),
        }
    }

    #[test]
    fn the_drafts_examples_decrypt_from_their_seeds() {
        let vectors: Vec<Vector> = serde_json::from_str(VECTORS).unwrap();
        assert_eq!(vectors.len(), 6);
        for vector in vectors {
            let seed = URL_SAFE_NO_PAD.decode(&vector.private_key).unwrap();
            let key = KemPrivateKey::from_seed(kind(&vector.alg), &seed).unwrap();
            assert_eq!(
                URL_SAFE_NO_PAD.encode(key.public_key().unwrap()),
                vector.public_key,
                "{}: public key from seed",
                vector.alg
            );
            let pem = key.to_pkcs8_pem().unwrap();
            let (plaintext, header) =
                decrypt_compact_with_private_pem(&vector.compact, pem.as_bytes(), &vector.alg)
                    .unwrap_or_else(|error| panic!("{}: {error}", vector.alg));
            assert_eq!(header.algorithm(), Some(vector.alg.as_str()));
            assert_eq!(plaintext, PLAINTEXT.as_bytes(), "{}: plaintext", vector.alg);
        }
    }
}
