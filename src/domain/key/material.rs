use std::fmt;

use super::model::{KeyDescriptor, KeyType, KeyUse};
use crate::secret::{HoldsSecret, SecretPurpose};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymmetricKeyAlgorithm {
    Aes256Gcm,
    XChaCha20Poly1305,
    /// Computes pseudonyms; never encrypts.
    HmacSha256,
}

impl SymmetricKeyAlgorithm {
    /// What a key of this algorithm is for.
    #[must_use]
    pub const fn key_use(self) -> KeyUse {
        match self {
            Self::Aes256Gcm | Self::XChaCha20Poly1305 => KeyUse::DataProtection,
            Self::HmacSha256 => KeyUse::Pseudonymization,
        }
    }
}

/// A symmetric key. `S` is the form its secret takes: the base64 plaintext
/// in memory, [`SealedSecret`] on its way to storage, or [`HeldSecret`] as
/// read back.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SymmetricKeyData<S = String> {
    pub key: S,
    pub algorithm: SymmetricKeyAlgorithm,
}

impl<S> fmt::Debug for SymmetricKeyData<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SymmetricKeyData")
            .field("key", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// An asymmetric key. Its public parts are always readable; `S` is the form
/// of its private key, as for [`SymmetricKeyData`].
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AsymmetricKeyData<S = String> {
    pub public_key: String,
    pub private_key: S,
    pub certificate: Option<String>,
}

impl<S> fmt::Debug for AsymmetricKeyData<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AsymmetricKeyData")
            .field("public_key", &self.public_key)
            .field("private_key", &"[REDACTED]")
            .field("certificate", &self.certificate)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyData<S = String> {
    Asymmetric(AsymmetricKeyData<S>),
    Symmetric(SymmetricKeyData<S>),
}

impl<S> KeyData<S> {
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::Asymmetric(_) => KeyType::Asymmetric,
            Self::Symmetric(_) => KeyType::Symmetric,
        }
    }

    /// The same key with its secret described by `describe`.
    #[must_use]
    pub fn map_secret_ref<T>(&self, describe: impl FnOnce(&S) -> T) -> KeyData<T> {
        match self {
            Self::Asymmetric(data) => KeyData::Asymmetric(AsymmetricKeyData {
                public_key: data.public_key.clone(),
                private_key: describe(&data.private_key),
                certificate: data.certificate.clone(),
            }),
            Self::Symmetric(data) => KeyData::Symmetric(SymmetricKeyData {
                key: describe(&data.key),
                algorithm: data.algorithm,
            }),
        }
    }
}

impl<S> KeyData<S> {
    /// What the secret of a key of this type is for.
    #[must_use]
    pub const fn secret_purpose(&self) -> SecretPurpose {
        match self {
            Self::Asymmetric(_) => SecretPurpose::KeyPrivate,
            Self::Symmetric(_) => SecretPurpose::KeySymmetric,
        }
    }

    /// The secret, whatever form it takes.
    #[must_use]
    pub const fn secret(&self) -> &S {
        match self {
            Self::Asymmetric(data) => &data.private_key,
            Self::Symmetric(data) => &data.key,
        }
    }
}

impl<S> HoldsSecret<S> for KeyData<S> {
    type Holding<T> = KeyData<T>;

    fn try_map_secrets<T, E>(
        self,
        mut map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<KeyData<T>, E> {
        let purpose = self.secret_purpose();
        Ok(match self {
            Self::Asymmetric(data) => KeyData::Asymmetric(AsymmetricKeyData {
                public_key: data.public_key,
                private_key: map(purpose, data.private_key)?,
                certificate: data.certificate,
            }),
            Self::Symmetric(data) => KeyData::Symmetric(SymmetricKeyData {
                key: map(purpose, data.key)?,
                algorithm: data.algorithm,
            }),
        })
    }
}

impl<S> HoldsSecret<S> for super::model::KeyWithMaterial<S> {
    type Holding<T> = super::model::KeyWithMaterial<T>;

    fn try_map_secrets<T, E>(
        self,
        map: impl FnMut(SecretPurpose, S) -> Result<T, E>,
    ) -> Result<super::model::KeyWithMaterial<T>, E> {
        Ok(super::model::KeyWithMaterial {
            descriptor: self.descriptor,
            data: self.data.try_map_secrets(map)?,
        })
    }
}

impl<S> super::model::KeyWithMaterial<S> {
    #[must_use]
    pub const fn descriptor(&self) -> &KeyDescriptor {
        &self.descriptor
    }
}

#[cfg(test)]
mod tests {
    use super::{AsymmetricKeyData, SymmetricKeyAlgorithm, SymmetricKeyData};

    #[test]
    fn debug_redacts_key_material_secrets() {
        let sym = SymmetricKeyData {
            key: "super-secret-symmetric-key".to_owned(),
            algorithm: SymmetricKeyAlgorithm::XChaCha20Poly1305,
        };
        let asym = AsymmetricKeyData {
            public_key: "pub-pem".to_owned(),
            private_key: "super-secret-private-key".to_owned(),
            certificate: None,
        };

        assert!(!format!("{sym:?}").contains("super-secret-symmetric-key"));
        assert!(!format!("{asym:?}").contains("super-secret-private-key"));
        assert!(format!("{asym:?}").contains("pub-pem"));
    }
}
