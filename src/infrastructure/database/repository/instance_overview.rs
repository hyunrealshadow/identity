use crate::database::timestamp::{DbDate, ToDb};
use async_trait::async_trait;
use identity_domain::{
    authentication::SessionStatus,
    instance_overview::{
        InstanceClientCounts, InstanceDailyCount, InstanceOverviewRepository,
        InstanceOverviewRepositoryError, InstanceResourceCounts, InstanceSessionCounts,
        InstanceUserCounts, NewUserWindow,
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, QueryTrait,
    sea_query::{Alias, Expr, ExprTrait, Func, IntoColumnRef},
};

use crate::database::entity::{client, client_openid_connect, resource, session, user};

pub struct InstanceOverviewRepositoryImpl {
    db: DatabaseConnection,
}

impl InstanceOverviewRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage_error(error: DbErr) -> InstanceOverviewRepositoryError {
    InstanceOverviewRepositoryError::QueryFailed(Box::new(error))
}

fn missing_row() -> InstanceOverviewRepositoryError {
    InstanceOverviewRepositoryError::QueryFailed(Box::new(DbErr::RecordNotFound(
        "instance overview aggregate row is missing".to_owned(),
    )))
}

/// Number of rows, counting only those matching `condition`.
fn count_where(column: impl IntoColumnRef, condition: impl Into<Condition>) -> Expr {
    Func::count(Expr::col(column)).filter(condition).into()
}

#[async_trait]
impl InstanceOverviewRepository for InstanceOverviewRepositoryImpl {
    #[tracing::instrument(
        skip_all,
        name = "db.query",
        fields(db.system = "postgresql", db.operation = "instance_overview_users")
    )]
    async fn user_counts(
        &self,
        window: NewUserWindow,
    ) -> Result<InstanceUserCounts, InstanceOverviewRepositoryError> {
        let (total, enabled) = user::Entity::find()
            .select_only()
            .expr(Expr::col((user::Entity, user::Column::Id)).count())
            .expr(count_where(
                (user::Entity, user::Column::Id),
                user::Column::Enabled.eq(true),
            ))
            .into_tuple::<(i64, i64)>()
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .ok_or_else(missing_row)?;

        // The bucket alias keeps the time zone bound once: grouping by a
        // repeated expression would bind it again as a different parameter.
        let bucket = Alias::new("bucket_date");
        let registrations = user::Entity::find()
            .select_only()
            .expr_as(
                Func::cust("timezone")
                    .args([
                        Expr::value(window.time_zone.name()),
                        Expr::col((user::Entity, user::Column::CreatedAt)),
                    ])
                    .cast_as("date"),
                "bucket_date",
            )
            .expr(Expr::col((user::Entity, user::Column::Id)).count())
            .filter(user::Column::CreatedAt.gte(window.start.to_db()))
            .filter(user::Column::CreatedAt.lt(window.end.to_db()))
            .group_by(Expr::col(bucket.clone()))
            .order_by_asc(Expr::col(bucket))
            .into_tuple::<(DbDate, i64)>()
            .all(&self.db)
            .await
            .map_err(storage_error)?
            .into_iter()
            .map(|(DbDate(date), count)| InstanceDailyCount { date, count })
            .collect();

        Ok(InstanceUserCounts {
            total,
            enabled,
            registrations,
        })
    }

    #[tracing::instrument(
        skip_all,
        name = "db.query",
        fields(db.system = "postgresql", db.operation = "instance_overview_clients")
    )]
    async fn client_counts(&self) -> Result<InstanceClientCounts, InstanceOverviewRepositoryError> {
        let (total, built_in, enabled) = client::Entity::find()
            .select_only()
            .expr(Expr::col((client::Entity, client::Column::Id)).count())
            .expr(count_where(
                (client::Entity, client::Column::Id),
                client::Column::BuiltIn.eq(true),
            ))
            .expr(count_where(
                (client::Entity, client::Column::Id),
                client::Column::Id.in_subquery(
                    client_openid_connect::Entity::find()
                        .select_only()
                        .column(client_openid_connect::Column::ClientId)
                        .into_query(),
                ),
            ))
            .into_tuple::<(i64, i64, i64)>()
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .ok_or_else(missing_row)?;
        Ok(InstanceClientCounts {
            total,
            enabled,
            built_in,
        })
    }

    #[tracing::instrument(
        skip_all,
        name = "db.query",
        fields(db.system = "postgresql", db.operation = "instance_overview_sessions")
    )]
    async fn session_counts(
        &self,
        generated_at: Timestamp,
    ) -> Result<InstanceSessionCounts, InstanceOverviewRepositoryError> {
        let now = generated_at.to_db();
        let lower = (generated_at - SignedDuration::from_hours(24)).to_db();
        let (active, created_last_24_hours) = session::Entity::find()
            .select_only()
            .expr(count_where(
                (session::Entity, session::Column::Id),
                Condition::all()
                    .add(session::Column::Status.eq(SessionStatus::ACTIVE.as_str()))
                    .add(session::Column::RevokedAt.is_null())
                    .add(session::Column::ExpiresAt.gt(now))
                    .add(user::Column::Enabled.eq(true))
                    .add(
                        Condition::any()
                            .add(user::Column::Locked.eq(false))
                            .add(user::Column::LockedUntil.lte(now)),
                    ),
            ))
            .expr(count_where(
                (session::Entity, session::Column::Id),
                Condition::all()
                    .add(session::Column::CreatedAt.gte(lower))
                    .add(session::Column::CreatedAt.lte(now)),
            ))
            .inner_join(user::Entity)
            .into_tuple::<(i64, i64)>()
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .ok_or_else(missing_row)?;
        Ok(InstanceSessionCounts {
            active,
            created_last_24_hours,
        })
    }

    #[tracing::instrument(
        skip_all,
        name = "db.query",
        fields(db.system = "postgresql", db.operation = "instance_overview_resources")
    )]
    async fn resource_counts(
        &self,
    ) -> Result<InstanceResourceCounts, InstanceOverviewRepositoryError> {
        let (total, enabled) = resource::Entity::find()
            .select_only()
            .expr(Expr::col((resource::Entity, resource::Column::Oid)).count())
            .expr(count_where(
                (resource::Entity, resource::Column::Oid),
                resource::Column::Enabled.eq(true),
            ))
            .into_tuple::<(i64, i64)>()
            .one(&self.db)
            .await
            .map_err(storage_error)?
            .ok_or_else(missing_row)?;
        Ok(InstanceResourceCounts { total, enabled })
    }
}
