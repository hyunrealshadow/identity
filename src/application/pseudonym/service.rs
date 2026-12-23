//! Converts between identifiers and the pseudonyms telemetry carries.
//!
//! A pseudonym cannot be inverted, so resolving one recomputes the pseudonym
//! of every existing user or session under the key it names. Nothing links
//! the two at rest. Every disclosed conversion is audited first.

use std::sync::Arc;

use identity_domain::{
    key::{KeyOid, KeyStatus},
    pseudonym::{
        Pseudonym, PseudonymConversion, PseudonymConversionKind, PseudonymRepository,
        PseudonymSubject, PseudonymSubjectKind,
    },
};
use jiff::Timestamp;

use super::Pseudonymizer;
use crate::{
    authorization::ManagementAuthority,
    error::{AppError, codes::instance},
    key::runtime::RuntimeKeyRingProvider,
};

const SCAN_BATCH: u64 = 5_000;

/// The pseudonym of an identifier under one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedPseudonym {
    pub pseudonym: Pseudonym,
    pub key_status: KeyStatus,
    pub key_created_at: Timestamp,
    /// Whether new telemetry carries this pseudonym.
    pub current: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPseudonym {
    pub key_oid: KeyOid,
    pub kind: PseudonymSubjectKind,
    /// `None` when no existing object has this pseudonym, for example because
    /// it has been deleted.
    pub subject: Option<PseudonymSubject>,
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
        self.record(authority, PseudonymConversionKind::Generate, subject)
            .await?;
        Ok(generated)
    }

    /// The user or session `pseudonym` stands for.
    #[tracing::instrument(skip_all, name = "pseudonym.resolve")]
    pub async fn resolve(
        &self,
        authority: &ManagementAuthority,
        pseudonym: &str,
        client_mutation_id: Option<&str>,
    ) -> Result<ResolvedPseudonym, AppError> {
        validate_client_mutation_id(client_mutation_id)?;
        let pseudonym: Pseudonym = pseudonym
            .trim()
            .parse()
            .map_err(|_| instance::error::InvalidPseudonym.with_field("pseudonym"))?;
        let pseudonymizer = self
            .runtime_key_ring
            .current_value()
            .pseudonymization()
            .key(pseudonym.key_oid)
            .and_then(Pseudonymizer::from_key)
            .ok_or_else(|| instance::error::PseudonymKeyUnavailable.with_field("pseudonym"))?;
        let subject = self.find_subject(&pseudonymizer, &pseudonym).await?;
        if let Some(subject) = subject {
            self.record(authority, PseudonymConversionKind::Resolve, subject)
                .await?;
        }
        Ok(ResolvedPseudonym {
            key_oid: pseudonym.key_oid,
            kind: pseudonym.purpose,
            subject,
        })
    }

    async fn find_subject(
        &self,
        pseudonymizer: &Pseudonymizer,
        pseudonym: &Pseudonym,
    ) -> Result<Option<PseudonymSubject>, AppError> {
        let kind = pseudonym.purpose;
        let mut after = None;
        loop {
            let batch = self
                .repository
                .list_subject_oids(kind, after, SCAN_BATCH)
                .await?;
            let Some(last) = batch.last().copied() else {
                return Ok(None);
            };
            let found = batch.into_iter().find(|oid| {
                pseudonymizer.digest(kind.as_ref(), &oid.to_string()) == pseudonym.digest
            });
            if let Some(oid) = found {
                return Ok(Some(PseudonymSubject { kind, oid }));
            }
            after = Some(last);
        }
    }

    async fn record(
        &self,
        authority: &ManagementAuthority,
        kind: PseudonymConversionKind,
        subject: PseudonymSubject,
    ) -> Result<(), AppError> {
        self.repository
            .record_conversion(PseudonymConversion {
                authority: authority.clone(),
                kind,
                subject,
            })
            .await
            .map_err(AppError::from)
    }
}

fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        instance::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}
