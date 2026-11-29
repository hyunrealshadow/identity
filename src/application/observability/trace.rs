use std::sync::{Arc, OnceLock};

use tracing::Span;
use url::Url;

/// Transport-neutral outbound header sink for trace propagation.
pub trait HeaderInjector {
    fn set(&mut self, name: &str, value: String);
}

/// Port for outbound dependency tracing and W3C propagation.
///
/// Application code creates the client span before awaiting an outbound call
/// and asks the port to inject trace context. The implementation decides
/// whether a target origin may receive internal context; arbitrary request
/// URIs, third-party JWKS endpoints and logout targets never inherit it by
/// default.
pub trait OutboundTrace: Send + Sync + 'static {
    /// Span describing one real outbound HTTP call. It records the method and
    /// target host, but not query strings or credentials.
    fn client_span(&self, method: &str, url: &Url) -> Span;

    /// Inject the active client trace context into outbound headers when the
    /// target origin is allowed. A no-op otherwise.
    fn inject(&self, url: &Url, headers: &mut dyn HeaderInjector);
}

/// Used when no outbound trace policy is installed. Spans are disabled and no
/// context is propagated.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopOutboundTrace;

impl OutboundTrace for NoopOutboundTrace {
    fn client_span(&self, _method: &str, _url: &Url) -> Span {
        Span::none()
    }

    fn inject(&self, _url: &Url, _headers: &mut dyn HeaderInjector) {}
}

static OUTBOUND_TRACE: OnceLock<Arc<dyn OutboundTrace>> = OnceLock::new();

/// Install the process-wide outbound trace policy. Called by the composition
/// root after configuration is loaded.
pub fn install_outbound_trace(trace: Arc<dyn OutboundTrace>) {
    let _ = OUTBOUND_TRACE.set(trace);
}

/// Outbound trace policy for dependency calls, or a no-op before startup.
#[must_use]
pub fn outbound_trace() -> Arc<dyn OutboundTrace> {
    OUTBOUND_TRACE
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(NoopOutboundTrace))
}
