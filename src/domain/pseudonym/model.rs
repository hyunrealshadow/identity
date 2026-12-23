use std::{fmt, str::FromStr};

use strum::{AsRefStr, EnumIter, IntoEnumIterator};
use thiserror::Error;
use uuid::Uuid;

use crate::key::KeyOid;

pub const PSEUDONYM_DIGEST_SIZE: usize = 32;

const PREFIX: &str = "hmac";

/// The kinds of object a pseudonym can be converted for. The serialized name
/// is the purpose written into the pseudonym and its MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, AsRefStr, EnumIter)]
pub enum PseudonymSubjectKind {
    #[strum(serialize = "user_oid")]
    User,
    #[strum(serialize = "session_oid")]
    Session,
}

impl PseudonymSubjectKind {
    fn from_purpose(purpose: &str) -> Option<Self> {
        Self::iter().find(|kind| kind.as_ref() == purpose)
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("not a pseudonym of a user or session")]
pub struct PseudonymParseError;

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

impl FromStr for Pseudonym {
    type Err = PseudonymParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split(':');
        let (Some(PREFIX), Some(key), Some(purpose), Some(digest), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(PseudonymParseError);
        };
        Ok(Self {
            key_oid: key.parse().map_err(|_| PseudonymParseError)?,
            purpose: PseudonymSubjectKind::from_purpose(purpose).ok_or(PseudonymParseError)?,
            digest: parse_digest(digest).ok_or(PseudonymParseError)?,
        })
    }
}

fn parse_digest(value: &str) -> Option<[u8; PSEUDONYM_DIGEST_SIZE]> {
    if value.len() != PSEUDONYM_DIGEST_SIZE * 2 {
        return None;
    }
    let mut digest = [0; PSEUDONYM_DIGEST_SIZE];
    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in digest.iter_mut().zip(pairs) {
        let high = char::from(*high).to_digit(16)?;
        let low = char::from(*low).to_digit(16)?;
        *byte = u8::try_from(high << 4 | low).ok()?;
    }
    Some(digest)
}

#[cfg(test)]
mod tests {
    use super::{Pseudonym, PseudonymParseError, PseudonymSubjectKind};
    use crate::key::KeyOid;

    fn pseudonym() -> Pseudonym {
        Pseudonym {
            key_oid: KeyOid::generate(),
            purpose: PseudonymSubjectKind::Session,
            digest: std::array::from_fn(|index| u8::try_from(index * 7).unwrap()),
        }
    }

    #[test]
    fn a_written_pseudonym_reads_back() {
        let pseudonym = pseudonym();
        assert_eq!(pseudonym.to_string().parse(), Ok(pseudonym));
    }

    #[test]
    fn anything_else_is_rejected() {
        let written = pseudonym().to_string();
        for value in [
            String::new(),
            "[REDACTED]".to_owned(),
            written.replace("session_oid", "email"),
            written.replacen("hmac", "sha", 1),
            format!("{written}00"),
            format!("{written}:x"),
            written[..written.len() - 1].to_owned(),
            format!("{}é", &written[..written.len() - 2]),
            "hmac:v1:user_oid:00".to_owned(),
        ] {
            assert_eq!(
                value.parse::<Pseudonym>(),
                Err(PseudonymParseError),
                "{value}"
            );
        }
    }
}
