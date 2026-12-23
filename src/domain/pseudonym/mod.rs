//! Keyed pseudonyms that stand in for identifiers in telemetry.

mod key_ring;
mod model;
mod repository;

pub use key_ring::PseudonymKeyRing;
pub use model::{PSEUDONYM_DIGEST_SIZE, Pseudonym, PseudonymSubject, PseudonymSubjectKind};
pub use repository::{PseudonymGeneration, PseudonymRepository, PseudonymRepositoryError};
