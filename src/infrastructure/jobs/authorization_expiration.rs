//! Marking expired authorizations inactive, every five minutes.

use apalis::prelude::BoxDynError;
use identity_application::error::ErrorDiagnostics;
use tracing::{error, info};

use super::periodic::PeriodicJob;
use crate::{
    database::repository::client_authorization::expire_due_authorizations_batch, state::AppState,
};

pub(super) const EXPIRATION: PeriodicJob = PeriodicJob {
    worker: "authorization-expiration",
    scheduler: "authorization-expiration-scheduler",
    queue: "identity.authorization_expiration",
    period_seconds: 300,
    cron: "0 */5 * * * *",
    run: |state| Box::pin(expire_authorizations(state)),
};

const EXPIRATION_BATCH_SIZE: u64 = 1_000;

async fn expire_authorizations(state: AppState) -> Result<(), BoxDynError> {
    let mut total = 0_u64;
    loop {
        let updated = expire_due_authorizations_batch(state.resources().db())
            .await
            .inspect_err(|error| {
                let diagnostics = ErrorDiagnostics::from_error(error);
                error!(
                    error_cause = %diagnostics.cause,
                    error_operation = diagnostics.operation,
                    stacktrace = diagnostics.backtrace.map(ToString::to_string),
                    completed_rows = total,
                    "authorization expiration batch failed"
                );
            })?;
        total += updated;
        if updated < EXPIRATION_BATCH_SIZE {
            break;
        }
    }
    if total > 0 {
        info!(total, "expired authorizations marked inactive");
    }
    Ok(())
}
