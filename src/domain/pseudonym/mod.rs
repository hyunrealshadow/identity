//! Keyed pseudonyms that stand in for identifiers in telemetry.
//!
//! A pseudonym is an HMAC of an identifier under a pseudonymization key. It
//! cannot be read back; converting one means recomputing the pseudonyms of the
//! objects that exist and comparing them.

mod key_ring;
mod model;
mod repository;

pub use key_ring::PseudonymKeyRing;
pub use model::{
    PSEUDONYM_DIGEST_SIZE, Pseudonym, PseudonymParseError, PseudonymSubject, PseudonymSubjectKind,
};
pub use repository::{
    PseudonymConversion, PseudonymConversionKind, PseudonymRepository, PseudonymRepositoryError,
};
