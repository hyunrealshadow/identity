//! Request authority shared by every instance management write.

use std::collections::BTreeSet;

use identity_domain::{
    authorization::{
        ActorContext, ManagementAuthorizationSnapshot, ManagementScope, PolicyVersion,
    },
    client::model::ClientOid,
};

/// Immutable request authority accepted by every management write.
///
/// It carries the authenticated actor, the exact management scopes of the
/// access token, the authorization snapshot of that credential, the issuing
/// client and the original derived client-authority fingerprint. None of it is
/// treated as proof: the repository re-locks the live client and policy,
/// derives the fingerprint from the same transaction and re-loads the
/// authoritative grants before any write. It never substitutes the current
/// value or a record optimistic-lock version into this value.
#[derive(Debug, Clone)]
pub struct ManagementAuthority {
    pub actor: ActorContext,
    pub token_scopes: BTreeSet<ManagementScope>,
    pub snapshot: Option<ManagementAuthorizationSnapshot>,
    pub client_oid: ClientOid,
    pub client_policy_version: PolicyVersion,
}

impl ManagementAuthority {
    #[must_use]
    pub fn new(
        actor: ActorContext,
        token_scopes: BTreeSet<ManagementScope>,
        snapshot: Option<ManagementAuthorizationSnapshot>,
        client_oid: ClientOid,
        client_policy_version: PolicyVersion,
    ) -> Self {
        Self {
            actor,
            token_scopes,
            snapshot,
            client_oid,
            client_policy_version,
        }
    }
}
