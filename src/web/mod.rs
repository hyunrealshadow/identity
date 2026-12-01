extern crate identity_application as application;
extern crate identity_domain as domain;
extern crate identity_infrastructure as infrastructure;
extern crate self as web;

mod bearer;
pub mod controllers;
pub mod cors;
pub mod error;
pub mod graphql;
pub mod health;
pub mod middleware;
pub mod router;
pub mod views;

#[cfg(test)]
pub(crate) fn disable_tracing_single_dispatch_fast_path() {
    use std::sync::OnceLock;
    use tracing::{Dispatch, subscriber::NoSubscriber};

    // Keep two live no-op dispatches so `tracing-core`'s `Rebuilder::JustOne`
    // fast path stays disabled while parallel tests run with thread-local
    // subscribers. Otherwise another thread with no subscriber can register a
    // shared callsite (such as `log_app_error`) as `Interest::never()`.
    static KEEPALIVE: OnceLock<(Dispatch, Dispatch)> = OnceLock::new();
    let _ = KEEPALIVE.get_or_init(|| {
        (
            Dispatch::new(NoSubscriber::default()),
            Dispatch::new(NoSubscriber::default()),
        )
    });
}
