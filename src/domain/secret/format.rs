//! The persisted envelope format, version 1.
//!
//! Each AAD is a sequence of fields, every field a big-endian `u32` byte
//! length followed by the bytes: strings as UTF-8, UUIDs as their 16 bytes in
//! network order, enumerations as their stored names. Changing any of this
//! breaks every stored secret; a new layout needs a new [`SecretScheme`].

use uuid::Uuid;

use super::model::{KekId, SecretOwner, SecretPurpose, SecretRef, SecretScheme};

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 16;
/// A wrapped DEK: the 32-byte key followed by its 16-byte tag.
pub const WRAPPED_DEK_SIZE: usize = KEY_SIZE + TAG_SIZE;

const CONTENT_CONTEXT: &str = "identity/secret/1";
const WRAP_CONTEXT: &str = "identity/secret-dek/1";

/// Binds the content to the secret, its owner and its purpose. Excludes the
/// key encryption key, so rewrapping never touches the content.
#[must_use]
pub fn content_aad(
    scheme: SecretScheme,
    reference: SecretRef,
    owner: SecretOwner,
    purpose: SecretPurpose,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128);
    push(&mut aad, CONTENT_CONTEXT.as_bytes());
    push(&mut aad, scheme.as_ref().as_bytes());
    push_uuid(&mut aad, reference.as_uuid());
    push(&mut aad, owner.kind.as_ref().as_bytes());
    push_uuid(&mut aad, owner.oid);
    push(&mut aad, purpose.as_ref().as_bytes());
    aad
}

/// Binds a wrapped DEK to its secret and to the key that wrapped it.
#[must_use]
pub fn wrap_aad(scheme: SecretScheme, reference: SecretRef, kid: &KekId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96);
    push(&mut aad, WRAP_CONTEXT.as_bytes());
    push(&mut aad, scheme.as_ref().as_bytes());
    push_uuid(&mut aad, reference.as_uuid());
    push(&mut aad, kid.as_str().as_bytes());
    aad
}

fn push(out: &mut Vec<u8>, field: &[u8]) {
    let length = u32::try_from(field.len()).expect("AAD fields are far below 4 GiB");
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(field);
}

fn push_uuid(out: &mut Vec<u8>, value: Uuid) {
    push(out, value.as_bytes());
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{content_aad, wrap_aad};
    use crate::secret::{
        KekId, SecretOwner, SecretOwnerKind, SecretPurpose, SecretRef, SecretScheme,
    };

    const REFERENCE: Uuid = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
    const OWNER: Uuid = Uuid::from_u128(0xffee_ddcc_bbaa_9988_7766_5544_3322_1100);

    fn field(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn content_aad_matches_the_version_1_layout() {
        let aad = content_aad(
            SecretScheme::XChaCha20Poly1305Envelope1,
            SecretRef::from_uuid(REFERENCE),
            SecretOwner::new(SecretOwnerKind::ClientCredential, OWNER),
            SecretPurpose::ClientSecret,
        );
        let expected = [
            field(b"identity/secret/1"),
            field(b"xchacha20poly1305-envelope-1"),
            field(&REFERENCE.into_bytes()),
            field(b"client_credential"),
            field(&OWNER.into_bytes()),
            field(b"client_secret"),
        ]
        .concat();
        assert_eq!(aad, expected);
        assert_eq!(&aad[..4], &[0, 0, 0, 17]);
    }

    #[test]
    fn wrap_aad_matches_the_version_1_layout() {
        let aad = wrap_aad(
            SecretScheme::XChaCha20Poly1305Envelope1,
            SecretRef::from_uuid(REFERENCE),
            &KekId::new("2026-12").unwrap(),
        );
        let expected = [
            field(b"identity/secret-dek/1"),
            field(b"xchacha20poly1305-envelope-1"),
            field(&REFERENCE.into_bytes()),
            field(b"2026-12"),
        ]
        .concat();
        assert_eq!(aad, expected);
    }

    #[test]
    fn length_prefixes_keep_adjacent_fields_apart() {
        let reference = SecretRef::from_uuid(REFERENCE);
        let scheme = SecretScheme::CURRENT;
        assert_ne!(
            wrap_aad(scheme, reference, &KekId::new("ab").unwrap()),
            wrap_aad(scheme, reference, &KekId::new("a").unwrap()),
        );
        let owner = SecretOwner::new(SecretOwnerKind::Setting, OWNER);
        assert_ne!(
            content_aad(scheme, reference, owner, SecretPurpose::SmtpPassword),
            content_aad(
                scheme,
                reference,
                owner,
                SecretPurpose::SmtpOauthClientSecret
            ),
        );
    }
}
