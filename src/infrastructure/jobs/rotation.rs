//! Hourly rotation of keys and built-in client secrets.

use apalis::prelude::BoxDynError;
use identity_application::observability::{BusinessEvent, EventValue, event_sink};
use tracing::{error, info};

use super::periodic::PeriodicJob;
use crate::state::AppState;

pub(super) const ROTATION: PeriodicJob = PeriodicJob {
    worker: "credential-rotation",
    scheduler: "credential-rotation-scheduler",
    queue: "identity.credential_rotation",
    period_seconds: 3_600,
    cron: "@hourly",
    run: |state| Box::pin(maintain_rotation(state)),
};

async fn maintain_rotation(state: AppState) -> Result<(), BoxDynError> {
    let mut first_error: Option<BoxDynError> = None;
    match state.services().key_rotation().maintain().await {
        Ok(rotated) if rotated > 0 => {
            info!(rotated, "keys rotated");
            event_sink().emit(
                BusinessEvent::audit("key.rotated")
                    .outcome("rotated")
                    .attribute(
                        "count",
                        EventValue::Integer(i64::try_from(rotated).unwrap_or(i64::MAX)),
                    ),
            );
        }
        Ok(_) => {}
        Err(error) => {
            error!(error = %error, "key rotation maintenance failed");
            first_error = Some(Box::new(error));
        }
    }
    match state.services().login_runtime().maintain().await {
        Ok(rotated) if rotated > 0 => {
            info!(rotated, "built-in client secrets rotated");
            event_sink().emit(
                BusinessEvent::audit("builtin_client.credential.rotated")
                    .outcome("rotated")
                    .attribute(
                        "count",
                        EventValue::Integer(i64::try_from(rotated).unwrap_or(i64::MAX)),
                    ),
            );
        }
        Ok(_) => {}
        Err(error) => {
            error!(error = %error, "built-in client secret rotation failed");
            if first_error.is_none() {
                first_error = Some(Box::new(error));
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}
