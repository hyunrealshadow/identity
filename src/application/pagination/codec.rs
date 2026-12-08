use std::fmt::{self, Write as _};

use identity_domain::{
    authentication::repository::SessionSortKey,
    key::DataProtectionError,
    pagination::{AuditCursorKey, Cursor, SortKey, Tie, TimestampOidKey},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::policy::{CursorPolicy, invalid_cursor_error, map_decode_error};
use crate::{data_protection::DataProtector, error::AppError};

const CURSOR_VERSION: u8 = 1;

/// Wire serialization adapter for domain cursor keys (`CursorKind::Key`).
///
/// Keeps `identity-domain` free of `serde` while preserving the exact JSON
/// plaintext wire format inside encrypted Relay cursor envelopes.
pub trait CursorKeyCodec: Sized {
    type Wire: Serialize + DeserializeOwned;

    fn to_wire(&self) -> Self::Wire;
    fn from_wire(wire: Self::Wire) -> Self;
}

#[derive(Debug, Serialize, Deserialize)]
pub enum TieWire {
    Id(i64),
    Oid(Uuid),
}

#[derive(Debug, Serialize, Deserialize)]
pub enum SortKeyWire {
    Timestamp {
        #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
        at: Timestamp,
        tie: TieWire,
    },
    Text {
        value: String,
        tie: TieWire,
    },
}

impl CursorKeyCodec for SortKey {
    type Wire = SortKeyWire;

    fn to_wire(&self) -> Self::Wire {
        match self {
            Self::Timestamp { at, tie } => SortKeyWire::Timestamp {
                at: *at,
                tie: match tie {
                    Tie::Id(id) => TieWire::Id(*id),
                    Tie::Oid(oid) => TieWire::Oid(*oid),
                },
            },
            Self::Text { value, tie } => SortKeyWire::Text {
                value: value.clone(),
                tie: match tie {
                    Tie::Id(id) => TieWire::Id(*id),
                    Tie::Oid(oid) => TieWire::Oid(*oid),
                },
            },
        }
    }

    fn from_wire(wire: Self::Wire) -> Self {
        match wire {
            SortKeyWire::Timestamp { at, tie } => Self::Timestamp {
                at,
                tie: match tie {
                    TieWire::Id(id) => Tie::Id(id),
                    TieWire::Oid(oid) => Tie::Oid(oid),
                },
            },
            SortKeyWire::Text { value, tie } => Self::Text {
                value,
                tie: match tie {
                    TieWire::Id(id) => Tie::Id(id),
                    TieWire::Oid(oid) => Tie::Oid(oid),
                },
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TimestampOidKeyWire {
    #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
    at: Timestamp,
    oid: Uuid,
}

impl CursorKeyCodec for TimestampOidKey {
    type Wire = TimestampOidKeyWire;

    fn to_wire(&self) -> Self::Wire {
        TimestampOidKeyWire {
            at: self.at,
            oid: self.oid,
        }
    }

    fn from_wire(wire: Self::Wire) -> Self {
        Self {
            at: wire.at,
            oid: wire.oid,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionSortKeyWire {
    #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
    last_active_at: Timestamp,
    id: i64,
}

impl CursorKeyCodec for SessionSortKey {
    type Wire = SessionSortKeyWire;

    fn to_wire(&self) -> Self::Wire {
        SessionSortKeyWire {
            last_active_at: self.last_active_at,
            id: self.id,
        }
    }

    fn from_wire(wire: Self::Wire) -> Self {
        Self {
            last_active_at: wire.last_active_at,
            id: wire.id,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditCursorKeyWire {
    #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
    occurred_at: Timestamp,
    id: i64,
    #[serde(with = "jiff::fmt::serde::timestamp::microsecond::required")]
    snapshot_at: Timestamp,
}

impl CursorKeyCodec for AuditCursorKey {
    type Wire = AuditCursorKeyWire;

    fn to_wire(&self) -> Self::Wire {
        AuditCursorKeyWire {
            occurred_at: self.occurred_at,
            id: self.id,
            snapshot_at: self.snapshot_at,
        }
    }

    fn from_wire(wire: Self::Wire) -> Self {
        Self {
            occurred_at: wire.occurred_at,
            id: wire.id,
            snapshot_at: wire.snapshot_at,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct CursorEnvelope<Key> {
    v: u8,
    scope: String,
    key: Key,
}

#[cfg(test)]
pub(crate) fn forge_envelope_bytes<Key: CursorKeyCodec>(scope: &str, key: Key) -> Vec<u8> {
    serde_json::to_vec(&CursorEnvelope {
        v: CURSOR_VERSION,
        scope: scope.to_owned(),
        key: key.to_wire(),
    })
    .expect("test envelope should serialize")
}

/// Failures produced when protecting or decoding structured application cursors.
#[derive(Debug)]
pub enum CursorCodecError {
    EmptyToken,
    Serialize(serde_json::Error),
    Protect(DataProtectionError),
    Unprotect(DataProtectionError),
    Deserialize(serde_json::Error),
}

impl fmt::Display for CursorCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyToken => f.write_str("cursor token is empty"),
            Self::Serialize(err) => write!(f, "failed to serialize cursor payload: {err}"),
            Self::Protect(err) => write!(f, "failed to protect cursor payload: {err}"),
            Self::Unprotect(err) => write!(f, "failed to unprotect cursor token: {err}"),
            Self::Deserialize(err) => write!(f, "failed to deserialize cursor payload: {err}"),
        }
    }
}

impl std::error::Error for CursorCodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EmptyToken => None,
            Self::Serialize(err) | Self::Deserialize(err) => Some(err),
            Self::Protect(err) | Self::Unprotect(err) => Some(err),
        }
    }
}

/// Encode raw bytes as lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Hash a serializable filter/order structure with SHA-256 into lowercase hex.
pub fn cursor_fingerprint<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let encoded = serde_json::to_vec(value)?;
    Ok(sha256_hex(&encoded))
}

/// Convenience wrapper for infallible filter/order structures hashed via JSON.
#[must_use]
pub fn json_filter_fingerprint<T: Serialize>(value: &T) -> String {
    cursor_fingerprint(value).unwrap_or_default()
}

/// Encrypt and authenticate a single JSON cursor payload.
pub async fn protect_json_cursor<T: Serialize>(
    protector: &dyn DataProtector,
    purpose: &str,
    payload: &T,
) -> Result<String, CursorCodecError> {
    let bytes = serde_json::to_vec(payload).map_err(CursorCodecError::Serialize)?;
    protector
        .protect(purpose, &bytes)
        .await
        .map_err(CursorCodecError::Protect)
}

/// Encrypt and authenticate a page of JSON cursor payloads in a single batch.
pub async fn protect_json_cursors<T: Serialize>(
    protector: &dyn DataProtector,
    purpose: &str,
    payloads: &[T],
) -> Result<Vec<String>, CursorCodecError> {
    if payloads.is_empty() {
        return Ok(Vec::new());
    }
    let mut plaintexts = Vec::with_capacity(payloads.len());
    for payload in payloads {
        plaintexts.push(serde_json::to_vec(payload).map_err(CursorCodecError::Serialize)?);
    }
    protector
        .protect_many(purpose, &plaintexts)
        .await
        .map_err(CursorCodecError::Protect)
}

/// Authenticate, decrypt, and deserialize a JSON cursor payload.
pub async fn unprotect_json_cursor<T: DeserializeOwned>(
    protector: &dyn DataProtector,
    purpose: &str,
    token: &str,
) -> Result<T, CursorCodecError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err(CursorCodecError::EmptyToken);
    }
    let bytes = protector
        .unprotect(purpose, trimmed)
        .await
        .map_err(CursorCodecError::Unprotect)?;
    serde_json::from_slice(&bytes).map_err(CursorCodecError::Deserialize)
}

/// Seal a batch of typed sort keys into protected [`Cursor<K>`] tokens bound
/// to `K::PURPOSE` and `scope_fingerprint`.
pub async fn encode_cursors<K: CursorPolicy>(
    protector: &dyn DataProtector,
    scope_fingerprint: &str,
    keys: &[&K::Key],
) -> Result<Vec<Cursor<K>>, AppError> {
    let envelopes = keys
        .iter()
        .map(|key| CursorEnvelope {
            v: CURSOR_VERSION,
            scope: scope_fingerprint.to_owned(),
            key: (*key).to_wire(),
        })
        .collect::<Vec<_>>();
    let tokens = protect_json_cursors(protector, K::PURPOSE, &envelopes)
        .await
        .map_err(AppError::internal)?;
    Ok(tokens.into_iter().map(Cursor::from_token).collect())
}

/// Decrypt, verify, and unpack a protected [`Cursor`] token for kind `K`.
pub async fn decode_cursor<K: CursorPolicy>(
    protector: &dyn DataProtector,
    scope_fingerprint: &str,
    token: &str,
) -> Result<K::Key, AppError> {
    let envelope: CursorEnvelope<<K::Key as CursorKeyCodec>::Wire> =
        unprotect_json_cursor(protector, K::PURPOSE, token)
            .await
            .map_err(|error| map_decode_error(K::ERRORS, error))?;
    let key = K::Key::from_wire(envelope.key);
    if envelope.v != CURSOR_VERSION || envelope.scope != scope_fingerprint || !K::validate_key(&key)
    {
        return Err(invalid_cursor_error(K::ERRORS));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_wire_formats_match_exact_json_contracts() {
        let ts = Timestamp::from_microsecond(1_700_000_000_123_456).unwrap();
        let oid = Uuid::parse_str("019c1234-5678-7abc-9def-0123456789ab").unwrap();

        let sort_ts = SortKey::created_at_id(ts, 42);
        let json = serde_json::to_string(&sort_ts.to_wire()).unwrap();
        assert_eq!(
            json,
            r#"{"Timestamp":{"at":1700000000123456,"tie":{"Id":42}}}"#
        );
        assert_eq!(
            SortKey::from_wire(serde_json::from_str(&json).unwrap()),
            sort_ts
        );

        let sort_text = SortKey::text_oid("alice", oid);
        let json = serde_json::to_string(&sort_text.to_wire()).unwrap();
        assert_eq!(
            json,
            r#"{"Text":{"value":"alice","tie":{"Oid":"019c1234-5678-7abc-9def-0123456789ab"}}}"#
        );
        assert_eq!(
            SortKey::from_wire(serde_json::from_str(&json).unwrap()),
            sort_text
        );

        let ts_oid = TimestampOidKey { at: ts, oid };
        let json = serde_json::to_string(&ts_oid.to_wire()).unwrap();
        assert_eq!(
            json,
            r#"{"at":1700000000123456,"oid":"019c1234-5678-7abc-9def-0123456789ab"}"#
        );
        assert_eq!(
            TimestampOidKey::from_wire(serde_json::from_str(&json).unwrap()),
            ts_oid
        );

        let session = SessionSortKey {
            last_active_at: ts,
            id: 7,
        };
        let json = serde_json::to_string(&session.to_wire()).unwrap();
        assert_eq!(json, r#"{"last_active_at":1700000000123456,"id":7}"#);
        assert_eq!(
            SessionSortKey::from_wire(serde_json::from_str(&json).unwrap()),
            session
        );

        let audit = AuditCursorKey {
            occurred_at: ts,
            id: 9,
            snapshot_at: ts,
        };
        let json = serde_json::to_string(&audit.to_wire()).unwrap();
        assert_eq!(
            json,
            r#"{"occurred_at":1700000000123456,"id":9,"snapshot_at":1700000000123456}"#
        );
        assert_eq!(
            AuditCursorKey::from_wire(serde_json::from_str(&json).unwrap()),
            audit
        );
    }
}
