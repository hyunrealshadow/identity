//! Maintenance runs queued once per period across all instances.

use std::{future::Future, pin::Pin};

use apalis::prelude::{BoxDynError, Data, TaskBuilder, TaskSink, TaskSinkError, WorkerBuilder};
use apalis_cron::{CronScheduler, Schedule, Tick, timezone::Utc};
use apalis_postgres::{Config, Error, PostgresStorage};
use sea_orm::sqlx::{self, PgPool};
use serde::{Deserialize, Serialize};
use tracing::error;
use uuid::Uuid;

use super::{BackgroundWorkers, spawn_until_shutdown};
use crate::state::AppState;

type RunFuture = Pin<Box<dyn Future<Output = Result<(), BoxDynError>> + Send>>;

/// One kind of maintenance run, fixed in code.
#[derive(Clone, Copy)]
pub(super) struct PeriodicJob {
    pub worker: &'static str,
    pub scheduler: &'static str,
    pub queue: &'static str,
    pub period_seconds: u64,
    pub run: fn(AppState) -> RunFuture,
}

/// Queued run. Its queue names the job; it carries nothing else.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PeriodicRun;

impl PeriodicJob {
    /// Queue the run of the period containing `timestamp_seconds`, once
    /// across all instances.
    async fn enqueue(
        &self,
        storage: &mut PostgresStorage<PeriodicRun>,
        timestamp_seconds: u64,
    ) -> Result<(), BoxDynError> {
        let task = TaskBuilder::new(PeriodicRun)
            .idempotency_key(period_key(
                self.queue,
                timestamp_seconds,
                self.period_seconds,
            ))
            .build();
        match storage.push_task(task).await {
            Ok(()) => Ok(()),
            Err(error) if already_queued(&error) => Ok(()),
            Err(error) => Err(Box::new(error)),
        }
    }

    /// Queue the current period's run, then keep a worker and a scheduler
    /// running until the application shuts down.
    pub(super) async fn spawn(
        self,
        state: &AppState,
        pool: &PgPool,
        workers: &mut BackgroundWorkers,
    ) {
        let storage = PostgresStorage::<PeriodicRun>::new(pool)
            .with_config(Config::default().queue(self.queue));
        let now = u64::try_from(jiff::Timestamp::now().as_second()).unwrap_or_default();
        if let Err(error) = self.enqueue(&mut storage.clone(), now).await {
            error!(error = %error, queue = self.queue, "failed to enqueue the initial run");
        }

        let worker_storage = storage.clone();
        let worker_state = state.clone();
        spawn_until_shutdown(state, workers, self.worker, move |signal| {
            WorkerBuilder::new(format!("{}-{}", self.worker, Uuid::new_v4()))
                .backend(worker_storage.clone())
                .data(worker_state.clone())
                .data(self)
                .build(handle_run)
                .run_until(signal)
        });
        spawn_until_shutdown(state, workers, self.scheduler, move |signal| {
            WorkerBuilder::new(format!("{}-{}", self.scheduler, Uuid::new_v4()))
                .backend(CronScheduler::new(Every::seconds(self.period_seconds)))
                .data(storage.clone())
                .data(self)
                .build(handle_tick)
                .run_until(signal)
        });
    }
}

async fn handle_run(
    _: PeriodicRun,
    job: Data<PeriodicJob>,
    state: Data<AppState>,
) -> Result<(), BoxDynError> {
    (job.run)((*state).clone()).await
}

async fn handle_tick(
    tick: Tick,
    job: Data<PeriodicJob>,
    storage: Data<PostgresStorage<PeriodicRun>>,
) -> Result<(), BoxDynError> {
    let mut storage = (*storage).clone();
    job.enqueue(&mut storage, tick.get_timestamp())
        .await
        .inspect_err(|error| error!(error = %error, queue = job.queue, "failed to enqueue run"))
}

/// The idempotency key of a maintenance run: every instance computes the
/// same key for one period, so the run is queued once whichever instance's
/// scheduler fires first.
fn period_key(prefix: &str, timestamp_seconds: u64, period_seconds: u64) -> String {
    format!(
        "{prefix}:{}",
        timestamp_seconds - timestamp_seconds % period_seconds
    )
}

/// Whether a push failed only because the run of this period is queued
/// already.
fn already_queued(error: &TaskSinkError<Error>) -> bool {
    matches!(
        error,
        TaskSinkError::PushError(Error::Database(sqlx::Error::Database(error)))
            if error.code().as_deref() == Some("23505")
    )
}

/// Ticks at every multiple of a fixed period since the Unix epoch, so all
/// instances tick together.
#[derive(Debug, Clone, Copy)]
pub(super) struct Every(u64);

impl Every {
    pub(super) const fn seconds(period: u64) -> Self {
        Self(period)
    }

    fn after(self, now: u64) -> u64 {
        now - now % self.0 + self.0
    }
}

impl Schedule<Utc> for Every {
    fn next_tick(&mut self, _: &Utc) -> Option<Tick<Utc>> {
        let now = u64::try_from(jiff::Timestamp::now().as_second()).ok()?;
        Some(Tick::new(self.after(now)))
    }
}

#[cfg(test)]
mod tests {
    use super::{Every, period_key};

    #[test]
    fn a_period_key_is_shared_within_the_period_only() {
        let hour = 3_600;
        let start = 1_790_000_000 - 1_790_000_000 % hour;
        assert_eq!(
            period_key("rotation", start, hour),
            period_key("rotation", start + hour - 1, hour)
        );
        assert_ne!(
            period_key("rotation", start, hour),
            period_key("rotation", start + hour, hour)
        );
    }

    #[test]
    fn ticks_fall_on_the_next_multiple_of_the_period() {
        let every = Every::seconds(300);
        assert_eq!(every.after(1_790_000_100), 1_790_000_400);
        assert_eq!(every.after(1_790_000_399), 1_790_000_400);
        assert_eq!(every.after(1_790_000_400), 1_790_000_700);
    }
}
