//! Typed encoding and decoding of the Global IDs used by GraphQL fields.

use async_graphql::{Context, ID, Result};
use identity_application::{error::codes::graphql, rbac::ScopeOid};
use identity_domain::{
    audit::AuditEventOid,
    client::model::ClientOid,
    global_id::{GlobalId, GlobalIdType, kind},
    key::KeyOid,
    openid_connect::OpenIdConnectCredentialOid,
    rbac::{GroupOid, ResourceOid, RoleOid},
    user::UserOid,
};
use uuid::Uuid;

use super::error::app_error;

fn encode_oid<T: GlobalIdType>(oid: Uuid) -> ID {
    ID(GlobalId::<T>::new(oid).encode())
}

fn decode_oid<T: GlobalIdType>(ctx: &Context<'_>, id: &ID) -> Result<Uuid> {
    GlobalId::<T>::decode(id.as_str())
        .map(|id| id.oid())
        .map_err(|_| app_error(ctx, graphql::error::InvalidGlobalId))
}

macro_rules! global_ids {
    ($($kind:ident: $oid:ty, $wrap:expr, $unwrap:expr => $encode:ident, $decode:ident;)+) => {$(
        pub(crate) fn $encode(oid: $oid) -> ID {
            encode_oid::<kind::$kind>($unwrap(oid))
        }

        pub(crate) fn $decode(ctx: &Context<'_>, id: &ID) -> Result<$oid> {
            decode_oid::<kind::$kind>(ctx, id).map($wrap)
        }
    )+};
}

global_ids! {
    User: UserOid, UserOid, Uuid::from => user_global_id, decode_user_oid;
    Group: GroupOid, GroupOid, Uuid::from => group_global_id, decode_group_oid;
    Role: RoleOid, RoleOid, Uuid::from => role_global_id, decode_role_oid;
    Scope: ScopeOid, ScopeOid, |oid: ScopeOid| oid.0 => scope_global_id, decode_scope_oid;
    Resource: ResourceOid, ResourceOid, Uuid::from => resource_global_id, decode_resource_oid;
    Client: ClientOid, ClientOid::from, Uuid::from => client_global_id, decode_client_oid;
    ClientCredential: OpenIdConnectCredentialOid, OpenIdConnectCredentialOid::from, Uuid::from
        => credential_global_id, decode_credential_oid;
    Key: KeyOid, KeyOid, |oid: KeyOid| oid.0 => key_global_id, decode_key_oid;
    AuditEvent: AuditEventOid, AuditEventOid::from_uuid, |oid: AuditEventOid| oid.as_uuid()
        => audit_event_global_id, decode_audit_event_oid;
}

pub(crate) fn decode_role_oids(ctx: &Context<'_>, ids: &[ID]) -> Result<Vec<RoleOid>> {
    ids.iter().map(|id| decode_role_oid(ctx, id)).collect()
}

pub(crate) fn decode_scope_oids(ctx: &Context<'_>, ids: &[ID]) -> Result<Vec<ScopeOid>> {
    ids.iter().map(|id| decode_scope_oid(ctx, id)).collect()
}
