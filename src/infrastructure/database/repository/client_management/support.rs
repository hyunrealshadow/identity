//! Error helpers for client management persistence.

use identity_application::client::ClientManagementRepositoryError;
use sea_orm::DbErr;

pub(super) fn storage(error: DbErr) -> ClientManagementRepositoryError {
    ClientManagementRepositoryError::Storage(Box::new(error))
}

pub(super) fn corrupt() -> ClientManagementRepositoryError {
    ClientManagementRepositoryError::CorruptRecord
}
