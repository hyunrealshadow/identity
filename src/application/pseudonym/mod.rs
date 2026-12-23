//! Pseudonyms for identifiers in telemetry, and their audited conversion.

mod error;
mod pseudonymizer;
mod service;

pub use pseudonymizer::Pseudonymizer;
pub use service::{GeneratedPseudonym, PseudonymService, PseudonymServiceDependencies};

#[cfg(test)]
mod tests;
