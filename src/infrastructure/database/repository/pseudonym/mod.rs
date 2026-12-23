//! Subject lookup and audited disclosure of pseudonym conversions.

use async_trait::async_trait;
use identity_domain::{
    audit::{AuditAction, AuditRecord},
    authorization::ManagementScope,
    pseudonym::{
        PseudonymConversion, PseudonymConversionKind, PseudonymRepository,
        PseudonymRepositoryError, PseudonymSubjectKind,
    },
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait,
};
use uuid::Uuid;

use super::authorization::authority_guard::{append_semantic_audit, recheck_authority};
use crate::database::entity::{session, user};

pub struct PgPseudonymRepository {
    db: DatabaseConnection,
}

impl PgPseudonymRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    async fn list_oids<E, C>(
        &self,
        oid: C,
        after: Option<Uuid>,
        limit: u64,
    ) -> Result<Vec<Uuid>, PseudonymRepositoryError>
    where
        E: EntityTrait<Column = C>,
        C: ColumnTrait,
    {
        let mut query = E::find().select_only().column(oid);
        if let Some(after) = after {
            query = query.filter(oid.gt(after));
        }
        query
            .order_by_asc(oid)
            .limit(limit)
            .into_tuple()
            .all(&self.db)
            .await
            .map_err(storage)
    }
}

fn storage(error: sea_orm::DbErr) -> PseudonymRepositoryError {
    PseudonymRepositoryError::Storage(Box::new(error))
}

const fn audit_action(kind: PseudonymConversionKind, subject: PseudonymSubjectKind) -> AuditAction {
    match (subject, kind) {
        (PseudonymSubjectKind::User, PseudonymConversionKind::Generate) => {
            AuditAction::UserPseudonymGenerate
        }
        (PseudonymSubjectKind::User, PseudonymConversionKind::Resolve) => {
            AuditAction::UserPseudonymResolve
        }
        (PseudonymSubjectKind::Session, PseudonymConversionKind::Generate) => {
            AuditAction::SessionPseudonymGenerate
        }
        (PseudonymSubjectKind::Session, PseudonymConversionKind::Resolve) => {
            AuditAction::SessionPseudonymResolve
        }
    }
}

#[async_trait]
impl PseudonymRepository for PgPseudonymRepository {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "list_pseudonym_subjects"))]
    async fn list_subject_oids(
        &self,
        kind: PseudonymSubjectKind,
        after: Option<Uuid>,
        limit: u64,
    ) -> Result<Vec<Uuid>, PseudonymRepositoryError> {
        match kind {
            PseudonymSubjectKind::User => {
                self.list_oids::<user::Entity, _>(user::Column::Oid, after, limit)
                    .await
            }
            PseudonymSubjectKind::Session => {
                self.list_oids::<session::Entity, _>(session::Column::Oid, after, limit)
                    .await
            }
        }
    }

    #[tracing::instrument(skip_all, name = "db.transaction", fields(db.system = "postgresql", db.operation = "record_pseudonym_conversion"))]
    async fn record_conversion(
        &self,
        conversion: PseudonymConversion,
    ) -> Result<(), PseudonymRepositoryError> {
        let PseudonymConversion {
            authority,
            kind,
            subject,
        } = conversion;
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(&txn, &authority, ManagementScope::PseudonymsConvert, None).await?;
        append_semantic_audit(
            &txn,
            &authority,
            AuditRecord::success(audit_action(kind, subject.kind), subject.oid),
        )
        .await?;
        txn.commit().await.map_err(storage)
    }
}
