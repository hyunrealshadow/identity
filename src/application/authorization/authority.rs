//! Request authority shared by every instance management write.

use std::collections::BTreeSet;

use identity_domain::{
    authorization::{ActorContext, ManagementScope},
    client::model::ClientOid,
};

/// Immutable request authority accepted by every management write.
///
/// It carries the authenticated actor, the management scopes of the access
/// token and the issuing client. None of it is treated as proof: the repository
/// re-locks the live client and re-loads the actor's current permissions and
/// the client's current scope ceiling before any write.
#[derive(Debug, Clone)]
pub struct ManagementAuthority {
    pub actor: ActorContext,
    pub token_scopes: BTreeSet<ManagementScope>,
    pub client_oid: ClientOid,
}

impl ManagementAuthority {
    #[must_use]
    pub fn new(
        actor: ActorContext,
        token_scopes: BTreeSet<ManagementScope>,
        client_oid: ClientOid,
    ) -> Self {
        Self {
            actor,
            token_scopes,
            client_oid,
        }
    }
}
