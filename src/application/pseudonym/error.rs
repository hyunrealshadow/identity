use identity_domain::pseudonym::PseudonymRepositoryError;

use crate::error::{
    AppError,
    codes::{authorization, instance},
};

impl From<PseudonymRepositoryError> for AppError {
    fn from(error: PseudonymRepositoryError) -> Self {
        match error {
            error @ PseudonymRepositoryError::Storage(_) => {
                instance::error::StorageFailed.with_source(error)
            }
            PseudonymRepositoryError::Authorization(source) => Self::from(source),
            error @ PseudonymRepositoryError::AuditFailed(_) => {
                authorization::error::AuditWriteFailed.with_source(error)
            }
        }
    }
}
