use base64::{Engine as _, engine::general_purpose::STANDARD};
use identity_domain::key::{KeyData, SymmetricKeyAlgorithm, SymmetricKeyData};
use rand::{RngExt as _, rng};
use zeroize::Zeroizing;

pub const SYMMETRIC_KEY_SIZE: usize = 32;

/// A new random key of `algorithm`.
#[must_use]
pub fn generate_symmetric_key(algorithm: SymmetricKeyAlgorithm) -> KeyData {
    let mut bytes = Zeroizing::new([0_u8; SYMMETRIC_KEY_SIZE]);
    rng().fill(bytes.as_mut_slice());
    KeyData::Symmetric(SymmetricKeyData {
        key: STANDARD.encode(bytes.as_slice()),
        algorithm,
    })
}
