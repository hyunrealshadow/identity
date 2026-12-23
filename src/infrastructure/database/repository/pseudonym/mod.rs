//! Audited disclosure of generated pseudonyms.

use async_trait::async_trait;
use identity_domain::{
    audit::{AuditAction, AuditRecord},
    authorization::ManagementScope,
    pseudonym::{
        PseudonymGeneration, PseudonymRepository, PseudonymRepositoryError, PseudonymSubjectKind,
    },
};
use sea_orm::{DatabaseConnection, TransactionTrait};

use super::authorization::authority_guard::{append_semantic_audit, recheck_authority};

pub struct PgPseudonymRepository {
    db: DatabaseConnection,
}

impl PgPseudonymRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage(error: sea_orm::DbErr) -> PseudonymRepositoryError {
    PseudonymRepositoryError::Storage(Box::new(error))
}

#[async_trait]
impl PseudonymRepository for PgPseudonymRepository {
    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "record_pseudonym_generation"))]
    async fn record_generation(
        &self,
        generation: PseudonymGeneration,
    ) -> Result<(), PseudonymRepositoryError> {
        let PseudonymGeneration { authority, subject } = generation;
        let action = match subject.kind {
            PseudonymSubjectKind::User => AuditAction::UserPseudonymGenerate,
            PseudonymSubjectKind::Session => AuditAction::SessionPseudonymGenerate,
        };
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::PseudonymsConvert, None).await?;
        append_semantic_audit(&txn, &authority, AuditRecord::success(action, subject.oid)).await?;
        txn.commit().await.map_err(storage)
    }
}
