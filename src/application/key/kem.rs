//! Private keys of request encryption KEMs, kept as their seeds as
//! draft-ietf-hpke-pq defines them: the 64-byte ML-KEM seed `d || z`
//! (FIPS 203) and the 32-byte X-Wing seed (draft-connolly-cfrg-xwing-kem).
//!
//! PKCS#8 carries an ML-KEM seed in the `seed [0] IMPLICIT OCTET STRING`
//! choice of the ML-KEM private key format, and an X-Wing seed as the raw
//! 32-byte private key.

use aws_lc_rs::{
    agreement, kem,
    rand::{SecureRandom, SystemRandom},
};
use const_oid::ObjectIdentifier;
use der::{
    Decode, Encode, Header, Length, Reader, SliceReader, Tag,
    asn1::{OctetStringRef, UintRef},
};
use ml_kem::{Decapsulate, KeyExport, MlKem768, MlKem1024, Seed};
use pem_rfc7468::LineEnding;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

use crate::domain::key::AsymmetricKeyAlgorithm;

const OID_ML_KEM_768: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");
const OID_ML_KEM_1024: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");
const OID_X_WING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.62253.25722");

const ML_KEM_SEED_LEN: usize = 64;
const X_WING_SEED_LEN: usize = 32;
const X25519_LEN: usize = 32;
const ML_KEM_768_PK_LEN: usize = 1184;
const ML_KEM_768_CT_LEN: usize = 1088;
const ML_KEM_1024_PK_LEN: usize = 1568;
const ML_KEM_1024_CT_LEN: usize = 1568;
/// `\.//^\`, the X-Wing combiner label.
const X_WING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];
/// DER of `[0] IMPLICIT OCTET STRING` holding 64 bytes.
const ML_KEM_SEED_PREFIX: [u8; 2] = [0x80, 0x40];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KemError {
    #[error("not a supported KEM private key")]
    UnsupportedKey,
    #[error("invalid KEM key: {0}")]
    InvalidKey(&'static str),
    #[error("invalid KEM ciphertext")]
    InvalidCiphertext,
    #[error("KEM operation failed: {0}")]
    Failed(&'static str),
}

/// The KEMs request encryption keys use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemKind {
    MlKem768,
    MlKem1024,
    /// MLKEM768-X25519, identical to X-Wing.
    XWing,
}

impl KemKind {
    #[must_use]
    pub const fn from_algorithm(algorithm: AsymmetricKeyAlgorithm) -> Option<Self> {
        match algorithm {
            AsymmetricKeyAlgorithm::MlKem768 => Some(Self::MlKem768),
            AsymmetricKeyAlgorithm::MlKem1024 => Some(Self::MlKem1024),
            AsymmetricKeyAlgorithm::MlKem768X25519 => Some(Self::XWing),
            _ => None,
        }
    }

    #[must_use]
    pub const fn algorithm(self) -> AsymmetricKeyAlgorithm {
        match self {
            Self::MlKem768 => AsymmetricKeyAlgorithm::MlKem768,
            Self::MlKem1024 => AsymmetricKeyAlgorithm::MlKem1024,
            Self::XWing => AsymmetricKeyAlgorithm::MlKem768X25519,
        }
    }

    #[must_use]
    pub const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlKem768 => OID_ML_KEM_768,
            Self::MlKem1024 => OID_ML_KEM_1024,
            Self::XWing => OID_X_WING,
        }
    }

    fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        [Self::MlKem768, Self::MlKem1024, Self::XWing]
            .into_iter()
            .find(|kind| kind.oid() == *oid)
    }

    #[must_use]
    pub const fn seed_len(self) -> usize {
        match self {
            Self::MlKem768 | Self::MlKem1024 => ML_KEM_SEED_LEN,
            Self::XWing => X_WING_SEED_LEN,
        }
    }

    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_PK_LEN,
            Self::MlKem1024 => ML_KEM_1024_PK_LEN,
            Self::XWing => ML_KEM_768_PK_LEN + X25519_LEN,
        }
    }

    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => ML_KEM_768_CT_LEN,
            Self::MlKem1024 => ML_KEM_1024_CT_LEN,
            Self::XWing => ML_KEM_768_CT_LEN + X25519_LEN,
        }
    }
}

/// A KEM private key: its kind and seed.
pub struct KemPrivateKey {
    kind: KemKind,
    seed: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KemPrivateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KemPrivateKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl KemPrivateKey {
    /// A new key from a random seed.
    ///
    /// # Errors
    /// When the system random generator fails.
    pub fn generate(kind: KemKind) -> Result<Self, KemError> {
        let mut seed = Zeroizing::new(vec![0_u8; kind.seed_len()]);
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| KemError::Failed("random seed"))?;
        Ok(Self { kind, seed })
    }

    /// The key a seed stands for, such as the `priv` of an AKP JWK.
    ///
    /// # Errors
    /// When the seed has the wrong length for `kind`.
    pub fn from_seed(kind: KemKind, seed: &[u8]) -> Result<Self, KemError> {
        if seed.len() != kind.seed_len() {
            return Err(KemError::InvalidKey("seed length"));
        }
        Ok(Self {
            kind,
            seed: Zeroizing::new(seed.to_vec()),
        })
    }

    /// Reads a PKCS#8 `PRIVATE KEY` PEM in seed form.
    ///
    /// # Errors
    /// [`KemError::UnsupportedKey`] for a PEM of another algorithm or form.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, KemError> {
        let (label, der_bytes) =
            pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|_| KemError::UnsupportedKey)?;
        let der_bytes = Zeroizing::new(der_bytes);
        if label != "PRIVATE KEY" {
            return Err(KemError::UnsupportedKey);
        }
        let mut reader = SliceReader::new(&der_bytes).map_err(|_| KemError::UnsupportedKey)?;
        let (oid, private_key) = reader
            .sequence(|seq| {
                let _version = UintRef::decode(seq)?;
                let oid = seq.sequence(ObjectIdentifier::decode)?;
                let private_key: &OctetStringRef = seq.decode()?;
                Ok::<_, der::Error>((oid, Zeroizing::new(private_key.as_bytes().to_vec())))
            })
            .map_err(|_| KemError::UnsupportedKey)?;
        let kind = KemKind::from_oid(&oid).ok_or(KemError::UnsupportedKey)?;
        let seed = match kind {
            KemKind::MlKem768 | KemKind::MlKem1024 => private_key
                .strip_prefix(&ML_KEM_SEED_PREFIX)
                .ok_or(KemError::UnsupportedKey)?,
            KemKind::XWing => private_key.as_slice(),
        };
        Self::from_seed(kind, seed).map_err(|_| KemError::UnsupportedKey)
    }

    /// The PKCS#8 `PRIVATE KEY` PEM of this key, in seed form.
    ///
    /// # Errors
    /// When DER or PEM encoding fails.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KemError> {
        let encoding = |_| KemError::Failed("PKCS#8 encoding");
        let private_key = Zeroizing::new(match self.kind {
            KemKind::MlKem768 | KemKind::MlKem1024 => {
                let mut value = ML_KEM_SEED_PREFIX.to_vec();
                value.extend_from_slice(&self.seed);
                value
            }
            KemKind::XWing => self.seed.to_vec(),
        });
        let mut algorithm = Vec::new();
        self.kind
            .oid()
            .encode_to_vec(&mut algorithm)
            .map_err(encoding)?;
        let mut body = Zeroizing::new(Vec::new());
        UintRef::new(&[0])
            .map_err(encoding)?
            .encode_to_vec(&mut body)
            .map_err(encoding)?;
        body.extend_from_slice(&der_sequence(&algorithm)?);
        OctetStringRef::new(&private_key)
            .map_err(encoding)?
            .encode_to_vec(&mut body)
            .map_err(encoding)?;
        let der = Zeroizing::new(der_sequence(&body)?);
        pem_rfc7468::encode_string("PRIVATE KEY", LineEnding::LF, &der)
            .map(Zeroizing::new)
            .map_err(|_| KemError::Failed("PEM encoding"))
    }

    #[must_use]
    pub const fn kind(&self) -> KemKind {
        self.kind
    }

    /// The encapsulation key, as `SerializePublicKey` gives it: for X-Wing
    /// the ML-KEM-768 key followed by the X25519 key.
    ///
    /// # Errors
    /// When the X25519 key cannot be derived.
    pub fn public_key(&self) -> Result<Vec<u8>, KemError> {
        match self.kind {
            KemKind::MlKem768 => Ok(ml_kem_768(&self.seed)?
                .encapsulation_key()
                .to_bytes()
                .to_vec()),
            KemKind::MlKem1024 => Ok(ml_kem_1024(&self.seed)?
                .encapsulation_key()
                .to_bytes()
                .to_vec()),
            KemKind::XWing => {
                let expanded = XWingKey::expand(&self.seed)?;
                let mut public_key = expanded.pk_m;
                public_key.extend_from_slice(&expanded.pk_x);
                Ok(public_key)
            }
        }
    }

    /// The shared secret `ciphertext` encapsulates to this key.
    ///
    /// # Errors
    /// [`KemError::InvalidCiphertext`] for a ciphertext of the wrong length.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, KemError> {
        if ciphertext.len() != self.kind.ciphertext_len() {
            return Err(KemError::InvalidCiphertext);
        }
        match self.kind {
            KemKind::MlKem768 => {
                let ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext)
                    .map_err(|_| KemError::InvalidCiphertext)?;
                Ok(shared(ml_kem_768(&self.seed)?.decapsulate(&ciphertext)))
            }
            KemKind::MlKem1024 => {
                let ciphertext = ml_kem::Ciphertext::<MlKem1024>::try_from(ciphertext)
                    .map_err(|_| KemError::InvalidCiphertext)?;
                Ok(shared(ml_kem_1024(&self.seed)?.decapsulate(&ciphertext)))
            }
            KemKind::XWing => XWingKey::expand(&self.seed)?.decapsulate(ciphertext),
        }
    }
}

fn shared(secret: ml_kem::SharedKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(secret.into())
}

fn ml_kem_seed(seed: &[u8]) -> Result<Seed, KemError> {
    Seed::try_from(seed).map_err(|_| KemError::InvalidKey("ML-KEM seed length"))
}

fn ml_kem_768(seed: &[u8]) -> Result<ml_kem::DecapsulationKey<MlKem768>, KemError> {
    Ok(ml_kem::DecapsulationKey::from_seed(ml_kem_seed(seed)?))
}

fn ml_kem_1024(seed: &[u8]) -> Result<ml_kem::DecapsulationKey<MlKem1024>, KemError> {
    Ok(ml_kem::DecapsulationKey::from_seed(ml_kem_seed(seed)?))
}

/// An X-Wing seed expanded as `expandDecapsulationKey` does: SHAKE256 to 96
/// bytes, the first 64 the ML-KEM-768 seed and the last 32 the X25519 key.
struct XWingKey {
    dk_m: ml_kem::DecapsulationKey<MlKem768>,
    sk_x: Zeroizing<[u8; X25519_LEN]>,
    pk_m: Vec<u8>,
    pk_x: [u8; X25519_LEN],
}

impl XWingKey {
    fn expand(seed: &[u8]) -> Result<Self, KemError> {
        let mut expanded = Zeroizing::new([0_u8; ML_KEM_SEED_LEN + X25519_LEN]);
        let mut shake = Shake256::default();
        shake.update(seed);
        shake.finalize_xof().read(expanded.as_mut_slice());
        let dk_m = ml_kem_768(&expanded[..ML_KEM_SEED_LEN])?;
        let mut sk_x = Zeroizing::new([0_u8; X25519_LEN]);
        sk_x.copy_from_slice(&expanded[ML_KEM_SEED_LEN..]);
        let pk_x = agreement::PrivateKey::from_private_key(&agreement::X25519, sk_x.as_slice())
            .map_err(|_| KemError::InvalidKey("X25519 key"))?
            .compute_public_key()
            .map_err(|_| KemError::InvalidKey("X25519 key"))?;
        let pk_x: [u8; X25519_LEN] = pk_x
            .as_ref()
            .try_into()
            .map_err(|_| KemError::InvalidKey("X25519 key"))?;
        let pk_m = dk_m.encapsulation_key().to_bytes().to_vec();
        Ok(Self {
            dk_m,
            sk_x,
            pk_m,
            pk_x,
        })
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, KemError> {
        let (ct_m, ct_x) = ciphertext.split_at(ML_KEM_768_CT_LEN);
        let ct_m = ml_kem::Ciphertext::<MlKem768>::try_from(ct_m)
            .map_err(|_| KemError::InvalidCiphertext)?;
        let ss_m = shared(self.dk_m.decapsulate(&ct_m));
        let private =
            agreement::PrivateKey::from_private_key(&agreement::X25519, self.sk_x.as_slice())
                .map_err(|_| KemError::InvalidKey("X25519 key"))?;
        agreement::agree(
            &private,
            agreement::UnparsedPublicKey::new(&agreement::X25519, ct_x),
            KemError::InvalidCiphertext,
            |ss_x| Ok(x_wing_combiner(ss_m.as_slice(), ss_x, ct_x, &self.pk_x)),
        )
    }
}

/// X-Wing's `Combiner(ss_M, ss_X, ct_X, pk_X)`.
fn x_wing_combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, ss_m);
    Digest::update(&mut hasher, ss_x);
    Digest::update(&mut hasher, ct_x);
    Digest::update(&mut hasher, pk_x);
    Digest::update(&mut hasher, X_WING_LABEL);
    Zeroizing::new(hasher.finalize().into())
}

/// Encapsulates a fresh shared secret to `public_key`, returning the
/// ciphertext and the secret.
///
/// # Errors
/// [`KemError::InvalidKey`] for a public key that is not one of `kind`.
pub fn encapsulate(
    kind: KemKind,
    public_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), KemError> {
    if public_key.len() != kind.public_key_len() {
        return Err(KemError::InvalidKey("public key length"));
    }
    let ml_kem = |algorithm, public_key| {
        let key = kem::EncapsulationKey::new(algorithm, public_key)
            .map_err(|_| KemError::InvalidKey("ML-KEM public key"))?;
        let (ciphertext, secret) = key
            .encapsulate()
            .map_err(|_| KemError::Failed("ML-KEM encapsulation"))?;
        let secret: [u8; 32] = secret
            .as_ref()
            .try_into()
            .map_err(|_| KemError::Failed("ML-KEM shared secret length"))?;
        Ok::<_, KemError>((ciphertext.as_ref().to_vec(), Zeroizing::new(secret)))
    };
    match kind {
        KemKind::MlKem768 => ml_kem(&kem::ML_KEM_768, public_key),
        KemKind::MlKem1024 => ml_kem(&kem::ML_KEM_1024, public_key),
        KemKind::XWing => {
            let (pk_m, pk_x) = public_key.split_at(ML_KEM_768_PK_LEN);
            let (mut ciphertext, ss_m) = ml_kem(&kem::ML_KEM_768, pk_m)?;
            let ephemeral =
                agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                    .map_err(|_| KemError::Failed("X25519 key generation"))?;
            let ct_x = ephemeral
                .compute_public_key()
                .map_err(|_| KemError::Failed("X25519 public key"))?;
            let secret = agreement::agree_ephemeral(
                ephemeral,
                agreement::UnparsedPublicKey::new(&agreement::X25519, pk_x),
                KemError::InvalidKey("X25519 public key"),
                |ss_x| Ok(x_wing_combiner(ss_m.as_slice(), ss_x, ct_x.as_ref(), pk_x)),
            )?;
            ciphertext.extend_from_slice(ct_x.as_ref());
            Ok((ciphertext, secret))
        }
    }
}

fn der_sequence(body: &[u8]) -> Result<Vec<u8>, KemError> {
    let encoding = |_| KemError::Failed("DER encoding");
    let header = Header::new(
        Tag::Sequence,
        Length::try_from(body.len()).map_err(encoding)?,
    );
    let mut out = Vec::with_capacity(body.len() + 4);
    header.encode_to_vec(&mut out).map_err(encoding)?;
    out.extend_from_slice(body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{KemKind, KemPrivateKey, encapsulate};

    #[test]
    fn pkcs8_keeps_the_seed_and_its_public_key() {
        for kind in [KemKind::MlKem768, KemKind::MlKem1024, KemKind::XWing] {
            let key = KemPrivateKey::generate(kind).unwrap();
            let pem = key.to_pkcs8_pem().unwrap();
            let read = KemPrivateKey::from_pkcs8_pem(&pem).unwrap();
            assert_eq!(read.kind(), kind);
            assert_eq!(read.public_key().unwrap(), key.public_key().unwrap());
            assert_eq!(key.public_key().unwrap().len(), kind.public_key_len());
        }
    }

    #[test]
    fn a_secret_encapsulated_to_the_public_key_decapsulates() {
        for kind in [KemKind::MlKem768, KemKind::MlKem1024, KemKind::XWing] {
            let key = KemPrivateKey::generate(kind).unwrap();
            let (ciphertext, secret) = encapsulate(kind, &key.public_key().unwrap()).unwrap();
            assert_eq!(ciphertext.len(), kind.ciphertext_len());
            assert_eq!(*key.decapsulate(&ciphertext).unwrap(), *secret);
            let other = KemPrivateKey::generate(kind).unwrap();
            assert_ne!(*other.decapsulate(&ciphertext).unwrap(), *secret);
        }
    }

    #[test]
    fn an_ml_kem_pkcs8_key_must_be_in_seed_form() {
        let key = KemPrivateKey::generate(KemKind::MlKem768).unwrap();
        let pem = key.to_pkcs8_pem().unwrap();
        // Another key's PEM label or a corrupted body is not a KEM key.
        assert!(KemPrivateKey::from_pkcs8_pem(&pem.replace("PRIVATE KEY", "PUBLIC KEY")).is_err());
        assert!(KemPrivateKey::from_seed(KemKind::MlKem768, &[0; 32]).is_err());
        assert!(KemPrivateKey::from_seed(KemKind::XWing, &[0; 64]).is_err());
    }
}
