//! Manual PII marking.
//!
//! Values are only protected when the developer explicitly wraps them in
//! [`Pii`] (redact or HMAC-pseudonymize) or [`Secret`] (never recorded).
//! Formatting goes through one process-wide pseudonymization key, replaced as
//! the key rotates, so console, OTLP logs, audit events and span attributes
//! observe the same rules before any output layer sees a string.

use std::{fmt, sync::Arc};

use arc_swap::ArcSwapOption;
use identity_application::pseudonym::Pseudonymizer;

/// Stands in for a value that must not be emitted.
pub const REDACTED: &str = "[REDACTED]";

static PSEUDONYMIZER: ArcSwapOption<Pseudonymizer> = ArcSwapOption::const_empty();

/// Use the pseudonymization key of the runtime key ring from now on. Without
/// one, which is the case until the ring is loaded, fields are redacted.
pub(crate) fn install(pseudonymizer: Option<Pseudonymizer>) {
    PSEUDONYMIZER.store(pseudonymizer.map(Arc::new));
}

/// A field that must not be emitted verbatim.
///
/// [`Pii::redacted`] always renders [`REDACTED`].
/// [`Pii::pseudonymized`] renders a keyed HMAC when the process has a
/// pseudonymization key, otherwise it falls back to [`REDACTED`] - never to the
/// raw value.
#[derive(Clone, Copy)]
pub struct Pii<T> {
    value: T,
    purpose: Option<&'static str>,
}

impl<T> Pii<T> {
    #[must_use]
    pub const fn redacted(value: T) -> Self {
        Self {
            value,
            purpose: None,
        }
    }

    /// Mark a field for value-correlation (`user_oid`, `session_oid`, ...).
    /// Purpose strings must be stable, low-cardinality literals.
    #[must_use]
    pub const fn pseudonymized(purpose: &'static str, value: T) -> Self {
        Self {
            value,
            purpose: Some(purpose),
        }
    }

    /// Access the raw value for business logic. Rendering never uses this.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }
}

impl<T: fmt::Display> Pii<T> {
    fn render_with(&self, pseudonymizer: Option<&Pseudonymizer>) -> String {
        match (self.purpose, pseudonymizer) {
            (Some(purpose), Some(pseudonymizer)) => pseudonymizer
                .pseudonymize(purpose, &self.value.to_string())
                .to_string(),
            _ => REDACTED.to_owned(),
        }
    }

    fn render(&self) -> String {
        self.render_with(PSEUDONYMIZER.load().as_deref())
    }
}

impl<T: fmt::Display> fmt::Display for Pii<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.render())
    }
}

impl<T: fmt::Display> fmt::Debug for Pii<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.render())
    }
}

/// Credentials and other values that must never appear in telemetry, at any
/// level, with or without a pseudonymization key. Rendering is always [`REDACTED`].
#[derive(Clone, Copy)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Access the raw value for business logic.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(REDACTED)
    }
}

#[cfg(test)]
mod tests {
    use identity_application::key::symmetric::generate_symmetric_key;
    use identity_domain::key::{
        KeyDescriptor, KeyOid, KeyType, KeyUse, KeyWithMaterial, SymmetricKeyAlgorithm,
    };
    use jiff::Timestamp;

    use super::{Pii, Pseudonymizer, REDACTED, Secret};

    #[test]
    fn secret_is_always_redacted() {
        let secret = Secret::new("s3cr3t");
        assert_eq!(secret.to_string(), REDACTED);
        assert_eq!(format!("{secret:?}"), REDACTED);
        assert_eq!(secret.expose(), &"s3cr3t");
    }

    #[test]
    fn redacted_pii_stays_redacted() {
        let pii = Pii::redacted("alice@example.com");
        assert_eq!(pii.to_string(), REDACTED);
        assert_eq!(format!("{pii:?}"), REDACTED);
    }

    #[test]
    fn missing_key_never_leaks_raw_value() {
        let value = "11111111-1111-1111-1111-111111111111";
        let pii = Pii::pseudonymized("user_oid", value);
        assert_eq!(pii.render_with(None), REDACTED);

        let key = pseudonymization_key();
        let pseudonym = pii.render_with(Pseudonymizer::from_key(&key).as_ref());
        assert!(pseudonym.starts_with(&format!("hmac:{}:user_oid:", key.descriptor.oid)));
        assert!(!pseudonym.contains(value));
    }

    fn pseudonymization_key() -> KeyWithMaterial {
        KeyWithMaterial {
            descriptor: KeyDescriptor {
                oid: KeyOid::generate(),
                key_type: KeyType::Symmetric,
                key_use: KeyUse::Pseudonymization,
                algorithms: vec![],
                key_ids: vec![],
                has_certificate: false,
                rotated_from: None,
                created_at: Timestamp::now(),
                expires_at: None,
                rotated_at: None,
                revoked_at: None,
                updated_at: None,
            },
            data: generate_symmetric_key(SymmetricKeyAlgorithm::HmacSha256),
        }
    }
}
