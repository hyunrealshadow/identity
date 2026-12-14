use crate::{
    application::error::{
        AppError,
        codes::{authorization, common, instance, key},
    },
    domain::key::{generator::KeyMaterialError, repository::KeyRepositoryError},
};

impl From<KeyMaterialError> for AppError {
    fn from(error: KeyMaterialError) -> Self {
        match error {
            KeyMaterialError::InvalidInput(_) => {
                key::error::UnsupportedAlgorithm::new("unknown").into()
            }
            other => common::error::InternalError.with_source(other),
        }
    }
}

impl From<KeyRepositoryError> for AppError {
    fn from(error: KeyRepositoryError) -> Self {
        match error {
            error @ KeyRepositoryError::Storage(_) => {
                instance::error::StorageFailed.with_source(error)
            }
            KeyRepositoryError::Authorization(source) => Self::from(source),
            error @ KeyRepositoryError::AuditFailed(_) => {
                authorization::error::AuditWriteFailed.with_source(error)
            }
            KeyRepositoryError::LastRecoverableAdministrator => {
                authorization::error::LastOwnerProtected.into()
            }
            KeyRepositoryError::NotFound => instance::error::KeyNotFound.into(),
            KeyRepositoryError::NotActive => instance::error::KeyNotCurrent.into(),
            KeyRepositoryError::LastActiveKey => instance::error::LastActiveKey.into(),
            KeyRepositoryError::AlreadyRevoked => instance::error::KeyAlreadyRevoked.into(),
            KeyRepositoryError::InvalidKeyType(_) => key::error::InvalidKeyType.into(),
            KeyRepositoryError::CertificateRequiresAsymmetricKey => {
                key::error::CertificateRequiresAsymmetricKey.into()
            }
            KeyRepositoryError::NoActiveKeyForAlgorithm(algorithm) => {
                instance::error::NoActiveSigningKeyForAlgorithm::new(algorithm.as_str()).into()
            }
            KeyRepositoryError::DefaultSigningAlgorithmLastKey(algorithm) => {
                instance::error::DefaultSigningAlgorithmLastKey::new(algorithm.as_str()).into()
            }
            other @ (KeyRepositoryError::InvalidPublicJwk(_)
            | KeyRepositoryError::UnsupportedAlgorithm(_)) => {
                common::error::InternalError.with_source(other)
            }
        }
    }
}
