//! Output port for business results, security audit facts and key events.
//!
//! Application use cases express what happened in domain terms and never touch
//! the observability pipeline directly. The infrastructure layer attaches an
//! implementation that renders PII markings, captures trace context and hands
//! records to a bounded, non-blocking exporter. Implementing this trait must
//! never block the caller and must never fail business operations.

mod event;
mod trace;

pub use event::{
    BusinessEvent, EventCategory, EventSeverity, EventSink, EventValue, NoopEventSink,
    error_outcome, event_sink, install_event_sink,
};
pub use trace::{
    HeaderInjector, NoopOutboundTrace, OutboundTrace, install_outbound_trace, outbound_trace,
};
