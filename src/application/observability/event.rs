use std::sync::{Arc, OnceLock};

use crate::error::{AppError, kind::ErrorKind};

/// Whether a record is a security audit fact or a business result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventCategory {
    Business,
    Audit,
}

/// Severity of an emitted event. Same values as diagnostic severity, applied at
/// the event boundary instead of the diagnostic filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSeverity {
    Info,
    Warn,
    Error,
}

/// Attribute value carried by an event.
#[derive(Clone, Debug, PartialEq)]
pub enum EventValue {
    Text(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
    /// PII that must render as `[REDACTED]` unless the deployment configured
    /// HMAC pseudonymization.
    Redacted(String),
    /// PII correlated by value across records. The purpose is a stable,
    /// low-cardinality field name.
    Pseudonymized {
        purpose: &'static str,
        value: String,
    },
    /// Credentials and other never-recordable values. Always `[REDACTED]`.
    Credential,
}

/// A key business result or security audit fact.
#[derive(Clone, Debug, PartialEq)]
pub struct BusinessEvent {
    pub name: &'static str,
    pub category: EventCategory,
    pub severity: EventSeverity,
    pub outcome: Option<&'static str>,
    pub reason: Option<&'static str>,
    pub attributes: Vec<(&'static str, EventValue)>,
}

impl BusinessEvent {
    #[must_use]
    pub fn business(name: &'static str) -> Self {
        Self {
            name,
            category: EventCategory::Business,
            severity: EventSeverity::Info,
            outcome: None,
            reason: None,
            attributes: Vec::new(),
        }
    }

    #[must_use]
    pub fn audit(name: &'static str) -> Self {
        Self {
            category: EventCategory::Audit,
            ..Self::business(name)
        }
    }

    #[must_use]
    pub fn severity(mut self, severity: EventSeverity) -> Self {
        self.severity = severity;
        self
    }

    #[must_use]
    pub fn outcome(mut self, outcome: &'static str) -> Self {
        self.outcome = Some(outcome);
        self
    }

    #[must_use]
    pub fn reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    #[must_use]
    pub fn attribute(mut self, key: &'static str, value: EventValue) -> Self {
        self.attributes.push((key, value));
        self
    }
}

/// Sink for key events and audit facts.
pub trait EventSink: Send + Sync + 'static {
    /// Enqueue an event. Implementations must not block waiting for export and
    /// must not return errors; dropped records are reflected in pipeline
    /// metrics instead.
    fn emit(&self, event: BusinessEvent);
}

/// Sink used when observability is disabled, in tests and in composition
/// roots that do not wire the pipeline.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn emit(&self, _event: BusinessEvent) {}
}

/// Bounded outcome/reason categories for a failed use case. The numeric error
/// code carries the specific cause; free-form error text never becomes a
/// metric label or event name.
#[must_use]
pub fn error_outcome(error: &AppError) -> (&'static str, &'static str) {
    match error.kind() {
        ErrorKind::Internal => ("failure", "system_error"),
        ErrorKind::Unauthorized => ("rejected", "unauthorized"),
        ErrorKind::Forbidden => ("rejected", "forbidden"),
        ErrorKind::Conflict => ("rejected", "conflict"),
        ErrorKind::Gone => ("rejected", "expired"),
        ErrorKind::Validation => ("rejected", "invalid_request"),
        ErrorKind::NotFound => ("rejected", "not_found"),
        ErrorKind::RateLimit => ("rejected", "rate_limited"),
    }
}

static EVENT_SINK: OnceLock<Arc<dyn EventSink>> = OnceLock::new();

/// Install the process-wide key event sink. Called by the composition root
/// once the observability pipeline is available.
pub fn install_event_sink(sink: Arc<dyn EventSink>) {
    let _ = EVENT_SINK.set(sink);
}

/// Process-wide key event sink, or a no-op before startup. Infrastructure
/// helpers that cannot receive the sink through their constructor (settings
/// cache, background tasks) use this accessor.
#[must_use]
pub fn event_sink() -> Arc<dyn EventSink> {
    EVENT_SINK
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(NoopEventSink))
}
