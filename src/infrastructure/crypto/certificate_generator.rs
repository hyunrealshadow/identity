use super::certificate::generate_self_signed_certificate;
use crate::{
    application::{error::AppError, key::asymmetric::CertificateGenerator},
    domain::key::AsymmetricKeyAlgorithm,
};
use jiff::Timestamp;

pub struct CertificateGeneratorImpl;

impl CertificateGenerator for CertificateGeneratorImpl {
    fn generate_self_signed(
        &self,
        private_key_pem: &str,
        domain: &str,
        algorithm: &AsymmetricKeyAlgorithm,
        not_before: Timestamp,
        not_after: Timestamp,
    ) -> Result<String, AppError> {
        generate_self_signed_certificate(private_key_pem, domain, algorithm, not_before, not_after)
            .map_err(AppError::internal)
    }
}
