use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use application::secret::{KeyEncryptionKeyRing, SecretRandom, SecretSealer};
use base64::{Engine, engine::general_purpose::STANDARD};
use domain::secret::{
    KekId, SealedSecret, SecretError, SecretExpectation, SecretOwner, SecretOwnerKind,
    SecretPurpose, SecretRef,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{KekRingError, StaticKeyEncryptionKeyRing, SystemSecretRandom, XChaCha20SecretCipher};

const OWNER: Uuid = Uuid::from_u128(0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100);

fn kid(value: &str) -> KekId {
    KekId::new(value).unwrap()
}

fn encoded(byte: u8) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(STANDARD.encode([byte; 32]).into_bytes())
}

fn ring(active: &str, keys: &[(&str, u8)]) -> Arc<StaticKeyEncryptionKeyRing> {
    Arc::new(
        StaticKeyEncryptionKeyRing::new(
            kid(active),
            keys.iter()
                .map(|(id, byte)| (kid(id), encoded(*byte)))
                .collect(),
        )
        .unwrap(),
    )
}

fn sealer_with(
    ring: Arc<StaticKeyEncryptionKeyRing>,
    random: Arc<dyn SecretRandom>,
) -> SecretSealer {
    SecretSealer::new(ring, Arc::new(XChaCha20SecretCipher), random)
}

fn sealer(ring: Arc<StaticKeyEncryptionKeyRing>) -> SecretSealer {
    sealer_with(ring, Arc::new(SystemSecretRandom::new()))
}

fn owner() -> SecretOwner {
    SecretOwner::new(SecretOwnerKind::ClientCredential, OWNER)
}

fn expect(sealed: &SealedSecret) -> SecretExpectation {
    SecretExpectation::new(sealed.reference, sealed.owner, sealed.purpose)
}

/// Yields 0x00, 0x01, 0x02, … so a seal is reproducible.
struct CountingRandom(Mutex<u8>);

impl SecretRandom for CountingRandom {
    fn fill(&self, buffer: &mut [u8]) -> Result<(), SecretError> {
        let mut next = self.0.lock().unwrap();
        for byte in buffer {
            *byte = *next;
            *next = next.wrapping_add(1);
        }
        Ok(())
    }
}

struct FailingRandom(AtomicBool);

impl SecretRandom for FailingRandom {
    fn fill(&self, _buffer: &mut [u8]) -> Result<(), SecretError> {
        self.0.store(true, Ordering::SeqCst);
        Err(SecretError::RandomUnavailable)
    }
}

/// The version 1 envelope of `b"vector plaintext"` for a client credential,
/// sealed under key `v1` (32 bytes of 0x11) with the counting random source.
/// The expected bytes were computed with libsodium's
/// `crypto_aead_xchacha20poly1305_ietf_encrypt`, not with this code.
mod vector {
    pub const REFERENCE: &str = "00010203-0405-4607-8809-0a0b0c0d0e0f";
    pub const WRAPPED_DEK: &str = "8fb9f605ee77761dd8b00cb8bae2d9b68ef1c4280a220e01d237b3f28297ff01c194328ca38b42d96a8e9abf404e38a2";
    pub const CIPHERTEXT: &str = "96837b9dbac86cc92ae32a6917238fa39dc1c73d63ef11814a1a78b026dc2ce0";
}

#[test]
fn version_1_vector_is_stable() {
    let sealer = sealer_with(
        ring("v1", &[("v1", 0x11)]),
        Arc::new(CountingRandom(Mutex::new(0))),
    );
    let sealed = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"vector plaintext")
        .unwrap();
    assert_eq!(sealed.reference.as_uuid().to_string(), vector::REFERENCE);
    assert_eq!(
        sealed.dek_nonce,
        std::array::from_fn(|index| 48 + index as u8)
    );
    assert_eq!(sealed.nonce, std::array::from_fn(|index| 72 + index as u8));
    assert_eq!(hex(&sealed.wrapped_dek), vector::WRAPPED_DEK);
    assert_eq!(hex(&sealed.ciphertext), vector::CIPHERTEXT);

    let opened = sealer.open(&expect(&sealed), &sealed).unwrap();
    assert_eq!(opened.expose(), b"vector plaintext");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn sealed_secrets_open_only_for_their_owner_and_purpose() {
    let sealer = sealer(ring("a", &[("a", 1)]));
    let sealed = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"shared secret")
        .unwrap();
    assert_eq!(
        sealer.open(&expect(&sealed), &sealed).unwrap().expose(),
        b"shared secret"
    );

    let other = SecretOwner::new(SecretOwnerKind::ClientCredential, Uuid::new_v4());
    let wrong_owner = SecretExpectation::new(sealed.reference, other, SecretPurpose::ClientSecret);
    assert_eq!(
        sealer.open(&wrong_owner, &sealed).unwrap_err(),
        SecretError::OwnerMismatch
    );
}

#[test]
fn seal_refuses_a_purpose_the_owner_kind_cannot_hold() {
    let sealer = sealer(ring("a", &[("a", 1)]));
    assert_eq!(
        sealer
            .seal(owner(), SecretPurpose::OtpSeed, b"x")
            .unwrap_err(),
        SecretError::OwnerMismatch
    );
}

#[test]
fn a_row_moved_to_another_owner_or_purpose_fails_authentication() {
    let sealer = sealer(ring("a", &[("a", 1)]));
    let setting = SecretOwner::new(SecretOwnerKind::Setting, OWNER);
    let sealed = sealer
        .seal(setting, SecretPurpose::SmtpPassword, b"smtp")
        .unwrap();

    // Someone with database access rewrites who the row belongs to; the
    // caller's expectation follows the rewritten row.
    let mut moved_owner = sealed.clone();
    moved_owner.owner.oid = Uuid::new_v4();
    let mut moved_purpose = sealed.clone();
    moved_purpose.purpose = SecretPurpose::SmtpOauthClientSecret;
    let mut moved_reference = sealed.clone();
    moved_reference.reference = SecretRef::generate();

    for tampered in [moved_owner, moved_purpose, moved_reference] {
        assert_eq!(
            sealer.open(&expect(&tampered), &tampered).unwrap_err(),
            SecretError::Corrupt
        );
    }
}

#[test]
fn any_altered_envelope_field_fails_authentication() {
    let sealer = sealer(ring("a", &[("a", 1), ("b", 2)]));
    let sealed = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"shared secret")
        .unwrap();

    let mut cases = Vec::new();
    let mut altered = sealed.clone();
    altered.wrapped_dek[0] ^= 1;
    cases.push(altered);
    let mut altered = sealed.clone();
    altered.dek_nonce[0] ^= 1;
    cases.push(altered);
    let mut altered = sealed.clone();
    altered.nonce[0] ^= 1;
    cases.push(altered);
    let mut altered = sealed.clone();
    let last = altered.ciphertext.len() - 1;
    altered.ciphertext[last] ^= 1;
    cases.push(altered);
    let mut altered = sealed.clone();
    altered.kid = kid("b");
    cases.push(altered);

    for case in cases {
        assert_eq!(
            sealer.open(&expect(&case), &case).unwrap_err(),
            SecretError::Corrupt
        );
    }
}

#[test]
fn truncated_envelopes_are_corrupt() {
    let sealer = sealer(ring("a", &[("a", 1)]));
    let sealed = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"")
        .unwrap();

    let mut short_dek = sealed.clone();
    short_dek.wrapped_dek.pop();
    let mut short_content = sealed.clone();
    short_content.ciphertext.truncate(15);
    for case in [short_dek, short_content] {
        assert_eq!(
            sealer.open(&expect(&case), &case).unwrap_err(),
            SecretError::Corrupt
        );
    }
}

#[test]
fn a_missing_or_different_key_encryption_key_never_opens() {
    let sealed = sealer(ring("a", &[("a", 1)]))
        .seal(owner(), SecretPurpose::ClientSecret, b"shared secret")
        .unwrap();

    let without_key = sealer(ring("b", &[("b", 2)]));
    assert_eq!(
        without_key.open(&expect(&sealed), &sealed).unwrap_err(),
        SecretError::KeyUnavailable
    );

    let same_name_other_key = sealer(ring("a", &[("a", 9)]));
    assert_eq!(
        same_name_other_key
            .open(&expect(&sealed), &sealed)
            .unwrap_err(),
        SecretError::Corrupt
    );
}

#[test]
fn rewrap_moves_only_the_dek_to_the_active_key() {
    let old = sealer(ring("a", &[("a", 1)]));
    let sealed = old
        .seal(owner(), SecretPurpose::ClientSecret, b"shared secret")
        .unwrap();

    let rotating = sealer(ring("b", &[("a", 1), ("b", 2)]));
    let rewrapped = rotating.rewrap(&sealed).unwrap().unwrap();
    assert_eq!(rewrapped.kid, kid("b"));
    assert_ne!(rewrapped.wrapped_dek, sealed.wrapped_dek);
    assert_ne!(rewrapped.dek_nonce, sealed.dek_nonce);
    assert_eq!(rewrapped.ciphertext, sealed.ciphertext);
    assert_eq!(rewrapped.nonce, sealed.nonce);
    assert_eq!(rewrapped.reference, sealed.reference);
    assert!(rotating.rewrap(&rewrapped).unwrap().is_none());

    let retired = sealer(ring("b", &[("b", 2)]));
    assert_eq!(
        retired
            .open(&expect(&rewrapped), &rewrapped)
            .unwrap()
            .expose(),
        b"shared secret"
    );
}

#[test]
fn a_failing_random_source_seals_nothing() {
    let random = Arc::new(FailingRandom(AtomicBool::new(false)));
    let sealer = sealer_with(ring("a", &[("a", 1)]), random.clone());
    assert_eq!(
        sealer
            .seal(owner(), SecretPurpose::ClientSecret, b"x")
            .unwrap_err(),
        SecretError::RandomUnavailable
    );
    assert!(random.0.load(Ordering::SeqCst));
}

#[test]
fn ring_rejects_unusable_configuration() {
    let build = |active: &str, keys: Vec<(&str, Zeroizing<Vec<u8>>)>| {
        StaticKeyEncryptionKeyRing::new(
            kid(active),
            keys.into_iter().map(|(id, key)| (kid(id), key)).collect(),
        )
        .map(|_| ())
    };
    assert_eq!(build("a", vec![]), Err(KekRingError::Empty));
    assert_eq!(
        build("a", vec![("a", Zeroizing::new(b"not base64!".to_vec()))]),
        Err(KekRingError::InvalidMaterial(kid("a")))
    );
    assert_eq!(
        build(
            "a",
            vec![(
                "a",
                Zeroizing::new(STANDARD.encode([1_u8; 31]).into_bytes())
            )]
        ),
        Err(KekRingError::InvalidMaterial(kid("a")))
    );
    assert_eq!(
        build("a", vec![("a", encoded(1)), ("a", encoded(2))]),
        Err(KekRingError::Duplicate(kid("a")))
    );
    assert_eq!(
        build("b", vec![("a", encoded(1))]),
        Err(KekRingError::ActiveMissing(kid("b")))
    );

    let mut with_newline = encoded(1);
    with_newline.push(b'\n');
    assert_eq!(build("a", vec![("a", with_newline)]), Ok(()));
}

#[test]
fn only_a_held_key_other_than_the_active_one_can_be_retired() {
    let build = |retired: &[&str]| {
        StaticKeyEncryptionKeyRing::new(
            kid("b"),
            vec![(kid("a"), encoded(1)), (kid("b"), encoded(2))],
        )
        .unwrap()
        .with_retired(retired.iter().map(|id| kid(id)).collect())
    };
    let ring = build(&["a"]).unwrap();
    assert_eq!(ring.retired(), [kid("a")]);
    assert!(ring.holds(&kid("a")) && !ring.holds(&kid("c")));
    assert_eq!(
        build(&["b"]).map(|_| ()),
        Err(KekRingError::ActiveRetired(kid("b")))
    );
    assert_eq!(
        build(&["c"]).map(|_| ()),
        Err(KekRingError::RetiredMissing(kid("c")))
    );
}

#[test]
fn ring_debug_names_keys_without_material() {
    let ring = ring("a", &[("a", 0x41)]);
    let printed = format!("{ring:?}");
    assert!(printed.contains("\"a\""));
    assert!(!printed.contains(&STANDARD.encode([0x41_u8; 32])));
    assert!(!printed.contains("65, 65"));
}

#[test]
fn open_many_checks_each_expectation_in_request_order() {
    let sealer = sealer(ring("v1", &[("v1", 0x11)]));
    let first = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"first")
        .unwrap();
    let second = sealer
        .seal(owner(), SecretPurpose::ClientSecret, b"second")
        .unwrap();
    let elsewhere = SecretExpectation::new(
        first.reference,
        SecretOwner::new(SecretOwnerKind::ClientCredential, Uuid::from_u128(7)),
        SecretPurpose::ClientSecret,
    );
    let missing =
        SecretExpectation::new(SecretRef::generate(), owner(), SecretPurpose::ClientSecret);

    let opened = sealer.open_many(
        &[
            expect(&second),
            elsewhere,
            missing,
            expect(&first),
            expect(&second),
        ],
        &[first.clone(), second.clone()],
    );

    let outcomes: Vec<Result<&[u8], &SecretError>> = opened
        .iter()
        .map(|result| result.as_ref().map(|value| value.expose()))
        .collect();
    assert_eq!(
        outcomes,
        vec![
            Ok(&b"second"[..]),
            Err(&SecretError::OwnerMismatch),
            Err(&SecretError::NotFound),
            Ok(&b"first"[..]),
            Ok(&b"second"[..]),
        ]
    );
}
