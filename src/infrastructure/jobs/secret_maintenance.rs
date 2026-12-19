//! Moving stored secrets off retired key encryption keys, and reporting what
//! each key wraps.
//!
//! Each run rewraps a bounded number of secrets under the keys this instance
//! is configured to retire, then records how many secrets every key wraps
//! and how many no owner references. An instance not configured to retire a
//! key leaves its secrets alone, so instances still on an older
//! configuration during a rolling restart never undo a rewrap.

use std::sync::OnceLock;

use apalis::prelude::BoxDynError;
use identity_application::{
    observability::{BusinessEvent, EventValue, event_sink},
    secret::{KekState, RewrapOutcome, SecretStatus},
};
use opentelemetry::{
    KeyValue, global,
    metrics::{Counter, Gauge},
};
use tracing::{error, info, warn};

use super::periodic::PeriodicJob;
use crate::state::AppState;

pub(super) const SECRET_MAINTENANCE: PeriodicJob = PeriodicJob {
    worker: "secret-maintenance",
    scheduler: "secret-maintenance-scheduler",
    queue: "identity.secret_maintenance",
    period_seconds: 600,
    run: |state| Box::pin(maintain_secrets(state)),
};

/// Secrets read and rewrapped together.
const BATCH: u64 = 100;
/// Batches per run; a run handles at most `BATCH * MAX_BATCHES` secrets.
const MAX_BATCHES: u32 = 50;

struct Instruments {
    stored: Gauge<u64>,
    unowned: Gauge<u64>,
    rewrap: Counter<u64>,
}

fn instruments() -> &'static Instruments {
    static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();
    INSTRUMENTS.get_or_init(|| {
        let meter = global::meter("identity.secret");
        Instruments {
            stored: meter
                .u64_gauge("identity.secret.stored")
                .with_description("Stored secrets per key encryption key and its state")
                .build(),
            unowned: meter
                .u64_gauge("identity.secret.unowned")
                .with_description("Stored secrets no owner references")
                .build(),
            rewrap: meter
                .u64_counter("identity.secret.rewrap")
                .with_description("Secrets handled by rewrap runs, by outcome")
                .build(),
        }
    })
}

async fn maintain_secrets(state: AppState) -> Result<(), BoxDynError> {
    let maintenance = state.services().secret_maintenance();
    let rewrap = maintenance.rewrap_retired(BATCH, MAX_BATCHES).await;
    if let Ok(outcome) = &rewrap {
        report_rewrap(outcome);
    }
    let status = maintenance.status().await;
    if let Ok(status) = &status {
        report_status(status);
    }
    if let Err(error) = &rewrap {
        error!(error = %error, "rewrapping secrets failed");
    }
    if let Err(error) = &status {
        error!(error = %error, "reading secret status failed");
    }
    rewrap?;
    status?;
    Ok(())
}

fn report_rewrap(outcome: &RewrapOutcome) {
    let instruments = instruments();
    for (name, count) in [
        ("rewrapped", outcome.rewrapped),
        ("changed", outcome.changed),
        ("failed", outcome.failed),
    ] {
        if count > 0 {
            instruments
                .rewrap
                .add(count, &[KeyValue::new("outcome", name)]);
        }
    }
    if outcome.rewrapped + outcome.changed + outcome.failed == 0 {
        return;
    }
    let count = |value: u64| EventValue::Integer(i64::try_from(value).unwrap_or(i64::MAX));
    event_sink().emit(
        BusinessEvent::business("secret.rewrap")
            .outcome(if outcome.failed > 0 {
                "partial"
            } else {
                "success"
            })
            .attribute("rewrapped", count(outcome.rewrapped))
            .attribute("changed", count(outcome.changed))
            .attribute("failed", count(outcome.failed))
            .attribute("complete", EventValue::Boolean(outcome.complete)),
    );
    if outcome.failed > 0 {
        warn!(
            rewrapped = outcome.rewrapped,
            failed = outcome.failed,
            "some secrets could not be rewrapped"
        );
    } else {
        info!(
            rewrapped = outcome.rewrapped,
            changed = outcome.changed,
            complete = outcome.complete,
            "secrets rewrapped"
        );
    }
}

fn report_status(status: &SecretStatus) {
    let instruments = instruments();
    for key in &status.keys {
        instruments.stored.record(
            key.secrets,
            &[
                KeyValue::new("kid", key.kid.as_str().to_owned()),
                KeyValue::new("state", key.state.as_str()),
            ],
        );
        if key.state == KekState::Unavailable && key.secrets > 0 {
            warn!(
                kid = key.kid.as_str(),
                secrets = key.secrets,
                "stored secrets are wrapped with a key encryption key this instance does not hold"
            );
        }
    }
    instruments.unowned.record(status.unowned, &[]);
    if status.unowned > 0 {
        warn!(
            secrets = status.unowned,
            "stored secrets are referenced by no owner"
        );
    }
}
