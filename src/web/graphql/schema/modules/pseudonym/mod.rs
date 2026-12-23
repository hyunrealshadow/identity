//! Conversion between user or session IDs and the pseudonyms that stand in
//! for them in logs and traces. Both directions are mutations because every
//! disclosed conversion is recorded in the security audit.

mod mutation;
mod types;

pub(crate) use mutation::PseudonymMutation;
