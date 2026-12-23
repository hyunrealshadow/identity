//! Generates audited telemetry pseudonyms for known identifiers.

use std::sync::Arc;

use identity_domain::{
    key::KeyStatus,
    pseudonym::{Pseudonym, PseudonymGeneration, PseudonymRepository, PseudonymSubject},
};
use jiff::Timestamp;

use super::Pseudonymizer;
use crate::{
    authorization::ManagementAuthority,
    error::{AppError, codes::instance},
    key::runtime::RuntimeKeyRingProvider,
};

/// The pseudonym of an identifier under one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedPseudonym {
    pub pseudonym: Pseudonym,
    pub key_status: KeyStatus,
    pub key_created_at: Timestamp,
    /// Whether new telemetry carries this pseudonym.
    pub current: bool,
}

pub struct PseudonymServiceDependencies {
    pub repository: Arc<dyn PseudonymRepository>,
    pub runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
}

pub struct PseudonymService {
    repository: Arc<dyn PseudonymRepository>,
    runtime_key_ring: Arc<dyn RuntimeKeyRingProvider>,
}

impl PseudonymService {
    #[must_use]
    pub fn new(deps: PseudonymServiceDependencies) -> Self {
        Self {
            repository: deps.repository,
            runtime_key_ring: deps.runtime_key_ring,
        }
    }

    /// The pseudonyms of `subject` under every key that is not revoked, newest
    /// first. The object need not exist any more.
    #[tracing::instrument(skip_all, name = "pseudonym.generate")]
    pub async fn generate(
        &self,
        authority: &ManagementAuthority,
        subject: PseudonymSubject,
        client_mutation_id: Option<&str>,
    ) -> Result<Vec<GeneratedPseudonym>, AppError> {
        validate_client_mutation_id(client_mutation_id)?;
        let ring = self.runtime_key_ring.current_value();
        let ring = ring.pseudonymization();
        let current = ring.current().map(|key| key.descriptor.oid);
        let now = Timestamp::now();
        let value = subject.oid.to_string();
        let generated: Vec<_> = ring
            .keys()
            .iter()
            .filter_map(|key| {
                Some(GeneratedPseudonym {
                    pseudonym: Pseudonymizer::from_key(key)?.pseudonymize(subject.kind, &value),
                    key_status: key.descriptor.status(now),
                    key_created_at: key.descriptor.created_at,
                    current: current == Some(key.descriptor.oid),
                })
            })
            .collect();
        if generated.is_empty() {
            return Err(instance::error::PseudonymKeyUnavailable.into());
        }
        self.repository
            .record_generation(PseudonymGeneration {
                authority: authority.clone(),
                subject,
            })
            .await
            .map_err(AppError::from)?;
        Ok(generated)
    }
}

fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        instance::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}
