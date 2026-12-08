use jiff::Timestamp;
use uuid::Uuid;

use super::event::{
    AuditAction, AuditActor, AuditAuthMethod, AuditCategory, AuditChange, AuditFailureReason,
    AuditOutcome, AuditTargetKind,
};
use crate::global_id::{GlobalId, kind};

/// Stable object identifier (`oid`) of a persisted security audit record.
pub type AuditEventOid = GlobalId<kind::AuditEvent>;

/// An immutable audit record as persisted in `audit`.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    pub oid: AuditEventOid,
    pub occurred_at: Timestamp,
    pub category: AuditCategory,
    pub action: AuditAction,
    pub outcome: AuditOutcome,
    pub failure_reason: Option<AuditFailureReason>,
    pub actor: AuditActor,
    pub target: Option<AuditTarget>,
    pub client_oid: Option<Uuid>,
    pub auth_methods: Vec<AuditAuthMethod>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
    pub changes: Vec<AuditChange>,
}

/// The object an audited action applied to, with its display snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTarget {
    pub kind: AuditTargetKind,
    pub oid: Uuid,
    pub label: Option<String>,
}

/// Stable keyset tie-breaker for security audit event pagination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditEventSortKey {
    pub occurred_at: Timestamp,
    pub id: i64,
}

/// Supported sort fields for security audit event connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditEventOrderField {
    #[default]
    OccurredAt,
}

impl AuditEventOrderField {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OccurredAt => "OccurredAt",
        }
    }
}

/// Sort directions for security audit event connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditEventOrderDirection {
    Asc,
    #[default]
    Desc,
}

impl AuditEventOrderDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "Asc",
            Self::Desc => "Desc",
        }
    }
}

/// Order specification for querying security audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditEventOrder {
    pub field: AuditEventOrderField,
    pub direction: AuditEventOrderDirection,
}
