use std::fmt;

use zeroize::Zeroizing;

use super::{
    error::SecretError,
    format::NONCE_SIZE,
    model::{KekId, SecretOwner, SecretPurpose, SecretRef, SecretScheme},
};

/// One stored secret: who owns it, what it is for, and its envelope. Nothing
/// here is plaintext, but none of it is logged either.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    pub reference: SecretRef,
    pub owner: SecretOwner,
    pub purpose: SecretPurpose,
    pub scheme: SecretScheme,
    pub kid: KekId,
    pub wrapped_dek: Vec<u8>,
    pub dek_nonce: [u8; NONCE_SIZE],
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedSecret")
            .field("reference", &self.reference)
            .field("owner", &self.owner)
            .field("purpose", &self.purpose)
            .field("scheme", &self.scheme)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// A secret as an owner record holds it: the reference the owner keeps and
/// the stored secret it names, if one was found. Opening it checks the
/// stored secret against the owner, never the other way round.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldSecret {
    pub reference: SecretRef,
    pub sealed: Option<SealedSecret>,
}

impl HeldSecret {
    #[must_use]
    pub const fn new(reference: SecretRef, sealed: Option<SealedSecret>) -> Self {
        Self { reference, sealed }
    }

    /// What opening it must find: this reference, for `owner` and `purpose`.
    #[must_use]
    pub const fn expectation(
        &self,
        owner: SecretOwner,
        purpose: SecretPurpose,
    ) -> SecretExpectation {
        SecretExpectation::new(self.reference, owner, purpose)
    }
}

impl From<SealedSecret> for HeldSecret {
    fn from(sealed: SealedSecret) -> Self {
        Self {
            reference: sealed.reference,
            sealed: Some(sealed),
        }
    }
}

impl fmt::Debug for HeldSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HeldSecret")
            .field("reference", &self.reference)
            .field("found", &self.sealed.is_some())
            .finish()
    }
}

/// What a caller expects of a secret, taken from the owner record it read and
/// the field it holds. A stored secret is never trusted to say who owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretExpectation {
    pub reference: SecretRef,
    pub owner: SecretOwner,
    pub purpose: SecretPurpose,
}

impl SecretExpectation {
    #[must_use]
    pub const fn new(reference: SecretRef, owner: SecretOwner, purpose: SecretPurpose) -> Self {
        Self {
            reference,
            owner,
            purpose,
        }
    }

    /// Whether the purpose may belong to this kind of owner at all.
    #[must_use]
    pub fn is_legal(&self) -> bool {
        self.purpose.owner_kind() == self.owner.kind
    }

    /// Refuses a stored secret that is not exactly the one expected.
    pub fn check(&self, sealed: &SealedSecret) -> Result<(), SecretError> {
        if !self.is_legal() {
            return Err(SecretError::OwnerMismatch);
        }
        if sealed.reference != self.reference {
            return Err(SecretError::NotFound);
        }
        if sealed.owner != self.owner || sealed.purpose != self.purpose {
            return Err(SecretError::OwnerMismatch);
        }
        Ok(())
    }
}

/// Decrypted secret bytes. Wiped when dropped, never printed, and not
/// clonable: borrow them for the call that needs them.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    #[must_use]
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text, for secrets that are text by construction.
    pub fn expose_str(&self) -> Result<&str, SecretError> {
        std::str::from_utf8(&self.0).map_err(|_| SecretError::Corrupt)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretValue([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{SealedSecret, SecretExpectation, SecretValue};
    use crate::secret::{
        KekId, SecretError, SecretOwner, SecretOwnerKind, SecretPurpose, SecretRef, SecretScheme,
    };

    fn sealed(owner: SecretOwner, purpose: SecretPurpose) -> SealedSecret {
        SealedSecret {
            reference: SecretRef::generate(),
            owner,
            purpose,
            scheme: SecretScheme::CURRENT,
            kid: KekId::new("k1").unwrap(),
            wrapped_dek: vec![1; 48],
            dek_nonce: [2; 24],
            nonce: [3; 24],
            ciphertext: vec![4; 20],
        }
    }

    #[test]
    fn check_accepts_only_the_exact_reference_owner_and_purpose() {
        let owner = SecretOwner::new(SecretOwnerKind::UserCredential, Uuid::new_v4());
        let stored = sealed(owner, SecretPurpose::OtpSeed);
        let expected = SecretExpectation::new(stored.reference, owner, SecretPurpose::OtpSeed);
        assert_eq!(expected.check(&stored), Ok(()));

        let other_owner = SecretOwner::new(SecretOwnerKind::UserCredential, Uuid::new_v4());
        let wrong_owner =
            SecretExpectation::new(stored.reference, other_owner, SecretPurpose::OtpSeed);
        assert_eq!(wrong_owner.check(&stored), Err(SecretError::OwnerMismatch));

        let wrong_reference =
            SecretExpectation::new(SecretRef::generate(), owner, SecretPurpose::OtpSeed);
        assert_eq!(wrong_reference.check(&stored), Err(SecretError::NotFound));
    }

    #[test]
    fn check_refuses_a_purpose_its_owner_kind_cannot_hold() {
        let owner = SecretOwner::new(SecretOwnerKind::UserCredential, Uuid::new_v4());
        let stored = sealed(owner, SecretPurpose::ClientSecret);
        let expected = SecretExpectation::new(stored.reference, owner, SecretPurpose::ClientSecret);
        assert!(!expected.is_legal());
        assert_eq!(expected.check(&stored), Err(SecretError::OwnerMismatch));
    }

    #[test]
    fn debug_output_hides_secret_material() {
        let value = SecretValue::new(Zeroizing::new(b"hunter2".to_vec()));
        assert!(!format!("{value:?}").contains("hunter2"));

        let owner = SecretOwner::new(SecretOwnerKind::Key, Uuid::new_v4());
        let stored = sealed(owner, SecretPurpose::KeyPrivate);
        let printed = format!("{stored:?}");
        assert!(!printed.contains("wrapped_dek") && !printed.contains("ciphertext"));
    }
}
