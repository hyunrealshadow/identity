//! Identifiers of the job queue's own tables, which have no entities here.

use sea_orm::DeriveIden;

#[derive(DeriveIden)]
pub(crate) enum Apalis {
    #[sea_orm(iden = "apalis")]
    Schema,
}

#[derive(DeriveIden)]
pub(crate) enum Jobs {
    Table,
    Id,
    JobType,
    Job,
    Status,
    Attempts,
    MaxAttempts,
    RunAt,
    Priority,
    DoneAt,
    LockBy,
}

#[derive(DeriveIden)]
pub(crate) enum Workers {
    Table,
    Id,
    LastSeen,
}
