//! Secrets at rest: owners keep a [`SecretRef`] in place of each secret and the
//! secret itself is stored apart, sealed under a key encryption key held
//! outside the database.

pub mod error;
pub mod format;
pub mod holder;
pub mod model;
pub mod repository;
pub mod sealed;

pub use error::SecretError;
pub use holder::{HoldsSecret, Sealed, Stored, held};
pub use model::{
    InvalidKekId, KekId, MAX_KEK_ID_LENGTH, ParseSecretFieldError, SecretOwner, SecretOwnerKind,
    SecretPurpose, SecretRef, SecretScheme,
};
pub use repository::{KekUsage, SecretRepository, SecretRepositoryError};
pub use sealed::{HeldSecret, SealedSecret, SecretExpectation, SecretValue};
