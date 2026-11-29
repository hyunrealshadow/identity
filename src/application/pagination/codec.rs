use std::fmt::{self, Write as _};

use identity_domain::{data_protection::DataProtectionError, pagination::Cursor};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use super::policy::{CursorPolicy, invalid_cursor_error, map_decode_error};
use crate::{data_protection::DataProtector, error::AppError};

const CURSOR_VERSION: u8 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct CursorEnvelope<Key> {
    v: u8,
    scope: String,
    key: Key,
}

#[cfg(test)]
pub(crate) fn forge_envelope_bytes<Key: Serialize>(scope: &str, key: Key) -> Vec<u8> {
    serde_json::to_vec(&CursorEnvelope {
        v: CURSOR_VERSION,
        scope: scope.to_owned(),
        key,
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
            key: *key,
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
    let envelope: CursorEnvelope<K::Key> = unprotect_json_cursor(protector, K::PURPOSE, token)
        .await
        .map_err(|error| map_decode_error(K::ERRORS, error))?;
    if envelope.v != CURSOR_VERSION
        || envelope.scope != scope_fingerprint
        || !K::validate_key(&envelope.key)
    {
        return Err(invalid_cursor_error(K::ERRORS));
    }
    Ok(envelope.key)
}
