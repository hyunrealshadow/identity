//! Removes finished jobs, which the queue keeps otherwise. Email jobs go as
//! soon as they finish: a delivered or abandoned message is reported in the
//! logs and events and its protected body has no further use. Maintenance
//! runs stay a day, so a restart within their period still finds the run
//! and does not queue it again. Every instance runs the same delete.

use crate::database::timestamp::{DbTimestamp, ToDb};
use apalis::prelude::{BoxDynError, Data, WorkerBuilder};
use apalis_cron::{CronScheduler, Tick};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    Condition, ConnectionTrait, SqlxPostgresConnector,
    sea_query::{DeleteStatement, Expr, ExprTrait, Func, Query},
    sqlx::PgPool,
};
use tracing::{debug, error};
use uuid::Uuid;

use super::{
    BackgroundWorkers, MAINTENANCE,
    periodic::Every,
    spawn_until_shutdown,
    tables::{Apalis, Jobs, Workers},
};
use crate::{email::EMAIL_QUEUE, state::AppState};

fn finished_jobs() -> DeleteStatement {
    Query::delete()
        .from_table((Apalis::Schema, Jobs::Table))
        .cond_where(
            Condition::any()
                .add(Expr::col(Jobs::Status).is_in(["Done", "Killed"]))
                .add(
                    Expr::col(Jobs::Status)
                        .eq("Failed")
                        .and(Expr::col(Jobs::Attempts).gte(Expr::col(Jobs::MaxAttempts))),
                ),
        )
        .cond_where(
            Condition::any()
                .add(Expr::col(Jobs::JobType).eq(EMAIL_QUEUE))
                .add(
                    Expr::col(Jobs::JobType)
                        .is_in(MAINTENANCE.iter().map(|job| job.queue))
                        .and(
                            Expr::expr(Func::coalesce([
                                Expr::col(Jobs::DoneAt),
                                Expr::col(Jobs::RunAt),
                            ]))
                            .lt(a_day_ago()),
                        ),
                ),
        )
        .to_owned()
}

fn stale_workers() -> DeleteStatement {
    Query::delete()
        .from_table((Apalis::Schema, Workers::Table))
        .and_where(Expr::col(Workers::LastSeen).lt(a_day_ago()))
        .and_where(Expr::not_exists(
            Query::select()
                .column(Jobs::LockBy)
                .from((Apalis::Schema, Jobs::Table))
                .and_where(
                    Expr::col((Jobs::Table, Jobs::LockBy)).equals((Workers::Table, Workers::Id)),
                )
                .to_owned(),
        ))
        .to_owned()
}

fn a_day_ago() -> DbTimestamp {
    (Timestamp::now() - SignedDuration::from_hours(24)).to_db()
}

async fn purge(_: Tick, pool: Data<PgPool>) -> Result<(), BoxDynError> {
    let db = SqlxPostgresConnector::from_sqlx_postgres_pool((*pool).clone());
    let removed = db
        .execute(&finished_jobs())
        .await
        .inspect_err(|error| error!(error = %error, "finished jobs could not be removed"))?
        .rows_affected();
    let pruned_workers = db
        .execute(&stale_workers())
        .await
        .inspect_err(|error| error!(error = %error, "stale worker rows could not be removed"))?
        .rows_affected();
    debug!(removed, pruned_workers, "finished jobs removed");
    Ok(())
}

pub(super) fn spawn_cleanup_worker(
    state: &AppState,
    pool: &PgPool,
    workers: &mut BackgroundWorkers,
) {
    let pool = pool.clone();
    spawn_until_shutdown(state, workers, "job-cleanup", move |signal| {
        WorkerBuilder::new(format!("job-cleanup-{}", Uuid::new_v4()))
            .backend(CronScheduler::new(Every::seconds(300)))
            .data(pool.clone())
            .build(purge)
            .run_until(signal)
    });
}
