use std::fmt;

use strum::AsRefStr;
use uuid::Uuid;

use crate::key::KeyOid;

pub const PSEUDONYM_DIGEST_SIZE: usize = 32;

const PREFIX: &str = "hmac";

/// The kinds of object that have telemetry pseudonyms. The serialized name
/// is the purpose written into the pseudonym and its MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, AsRefStr)]
pub enum PseudonymSubjectKind {
    #[strum(serialize = "user_oid")]
    User,
    #[strum(serialize = "session_oid")]
    Session,
}

/// An object a pseudonym stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PseudonymSubject {
    pub kind: PseudonymSubjectKind,
    pub oid: Uuid,
}

/// `hmac:<key id>:<purpose>:<hex digest>`. The key ID is the key's Global ID,
/// as key management shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pseudonym<P = PseudonymSubjectKind> {
    pub key_oid: KeyOid,
    pub purpose: P,
    pub digest: [u8; PSEUDONYM_DIGEST_SIZE],
}

impl<P: AsRef<str>> fmt::Display for Pseudonym<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{PREFIX}:{}:{}:",
            self.key_oid,
            self.purpose.as_ref()
        )?;
        self.digest
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}
