use async_graphql::{Context, Enum, ID, InputObject, Result, SimpleObject};
use identity_application::{
    error::codes::instance,
    pseudonym::{GeneratedPseudonym, ResolvedPseudonym},
};
use identity_domain::{
    global_id::{GlobalId, kind},
    pseudonym::{PseudonymSubject, PseudonymSubjectKind},
};

use crate::graphql::schema::{
    error::app_error,
    global_id::{encode_global_id, key_global_id},
    modules::key::KeyStatusValue,
    scalar::DateTime,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(name = "PseudonymSubjectKind", remote = "PseudonymSubjectKind")]
pub(crate) enum PseudonymSubjectKindValue {
    User,
    Session,
}

#[derive(InputObject)]
pub(crate) struct GeneratePseudonymsInput {
    /// Global ID of a user or session. It may have been deleted.
    pub id: ID,
    pub client_mutation_id: Option<String>,
}

#[derive(InputObject)]
pub(crate) struct ResolvePseudonymInput {
    /// A pseudonym as logs and traces carry it, starting with `hmac:`.
    #[graphql(validator(max_length = 256))]
    pub pseudonym: String,
    pub client_mutation_id: Option<String>,
}

/// The pseudonym of a user or session under one key.
#[derive(SimpleObject)]
pub(crate) struct Pseudonym {
    value: String,
    key_id: ID,
    key_status: KeyStatusValue,
    key_created_at: DateTime,
    /// Whether new logs and traces carry this pseudonym.
    current: bool,
}

impl From<GeneratedPseudonym> for Pseudonym {
    fn from(generated: GeneratedPseudonym) -> Self {
        Self {
            value: generated.pseudonym.to_string(),
            key_id: key_global_id(generated.pseudonym.key_oid),
            key_status: generated.key_status.into(),
            key_created_at: generated.key_created_at.into(),
            current: generated.current,
        }
    }
}

#[derive(SimpleObject)]
pub(crate) struct GeneratePseudonymsPayload {
    kind: PseudonymSubjectKindValue,
    /// Newest key first.
    pseudonyms: Vec<Pseudonym>,
    client_mutation_id: Option<String>,
}

impl GeneratePseudonymsPayload {
    pub(crate) fn new(
        subject: PseudonymSubject,
        pseudonyms: Vec<GeneratedPseudonym>,
        client_mutation_id: Option<String>,
    ) -> Self {
        Self {
            kind: subject.kind.into(),
            pseudonyms: pseudonyms.into_iter().map(Into::into).collect(),
            client_mutation_id,
        }
    }
}

#[derive(SimpleObject)]
pub(crate) struct ResolvePseudonymPayload {
    kind: PseudonymSubjectKindValue,
    key_id: ID,
    /// Global ID of the matching user or session, or null when none exists any
    /// more.
    subject_id: Option<ID>,
    client_mutation_id: Option<String>,
}

impl ResolvePseudonymPayload {
    pub(crate) fn new(resolved: ResolvedPseudonym, client_mutation_id: Option<String>) -> Self {
        Self {
            kind: resolved.kind.into(),
            key_id: key_global_id(resolved.key_oid),
            subject_id: resolved.subject.map(subject_id),
            client_mutation_id,
        }
    }
}

fn subject_id(subject: PseudonymSubject) -> ID {
    match subject.kind {
        PseudonymSubjectKind::User => {
            encode_global_id(GlobalId::<kind::User>::from_uuid(subject.oid))
        }
        PseudonymSubjectKind::Session => {
            encode_global_id(GlobalId::<kind::Session>::from_uuid(subject.oid))
        }
    }
}

/// The kind of the Global ID decides what the pseudonyms are made for.
pub(crate) fn decode_subject(ctx: &Context<'_>, id: &ID) -> Result<PseudonymSubject> {
    let id = id.trim();
    let user = GlobalId::<kind::User>::decode(id).map(|id| (PseudonymSubjectKind::User, id.oid()));
    user.or_else(|_| {
        GlobalId::<kind::Session>::decode(id).map(|id| (PseudonymSubjectKind::Session, id.oid()))
    })
    .map(|(kind, oid)| PseudonymSubject { kind, oid })
    .map_err(|_| {
        app_error(
            ctx,
            instance::error::InvalidPseudonymSubject.with_field("id"),
        )
    })
}
