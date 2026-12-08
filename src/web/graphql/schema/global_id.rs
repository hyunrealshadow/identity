//! Typed encoding and decoding of the Global IDs used by GraphQL fields.

use async_graphql::{Context, ID, Result};
use identity_application::error::codes::graphql;
use identity_domain::{
    audit::AuditEventOid,
    authorization::{GroupOid, ResourceOid, RoleOid, ScopeOid},
    client::{ClientCredentialOid, ClientOid},
    global_id::{GlobalId, GlobalIdType, kind},
    key::KeyOid,
    user::UserOid,
};
use uuid::Uuid;

use super::error::app_error;

pub(crate) fn encode_global_id<T: GlobalIdType>(id: GlobalId<T>) -> ID {
    ID(id.encode())
}

pub(crate) fn decode_global_id<T: GlobalIdType>(ctx: &Context<'_>, id: &ID) -> Result<GlobalId<T>> {
    GlobalId::<T>::decode(id.as_str()).map_err(|_| app_error(ctx, graphql::error::InvalidGlobalId))
}

fn encode_oid<T: GlobalIdType>(oid: Uuid) -> ID {
    encode_global_id(GlobalId::<T>::from_uuid(oid))
}

fn decode_oid<T: GlobalIdType>(ctx: &Context<'_>, id: &ID) -> Result<Uuid> {
    decode_global_id::<T>(ctx, id).map(Uuid::from)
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

pub(crate) fn user_global_id(oid: UserOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_user_oid(ctx: &Context<'_>, id: &ID) -> Result<UserOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn client_global_id(oid: ClientOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_client_oid(ctx: &Context<'_>, id: &ID) -> Result<ClientOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn credential_global_id(oid: ClientCredentialOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_credential_oid(ctx: &Context<'_>, id: &ID) -> Result<ClientCredentialOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn group_global_id(oid: GroupOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_group_oid(ctx: &Context<'_>, id: &ID) -> Result<GroupOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn role_global_id(oid: RoleOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_role_oid(ctx: &Context<'_>, id: &ID) -> Result<RoleOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn scope_global_id(oid: ScopeOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_scope_oid(ctx: &Context<'_>, id: &ID) -> Result<ScopeOid> {
    decode_global_id(ctx, id)
}

pub(crate) fn resource_global_id(oid: ResourceOid) -> ID {
    encode_global_id(oid)
}

pub(crate) fn decode_resource_oid(ctx: &Context<'_>, id: &ID) -> Result<ResourceOid> {
    decode_global_id(ctx, id)
}

global_ids! {
    Key: KeyOid, KeyOid::from_uuid, |oid: KeyOid| oid.as_uuid() => key_global_id, decode_key_oid;
    AuditEvent: AuditEventOid, AuditEventOid::from_uuid, |oid: AuditEventOid| oid.as_uuid()
        => audit_event_global_id, decode_audit_event_oid;
}

pub(crate) fn decode_role_oids(ctx: &Context<'_>, ids: &[ID]) -> Result<Vec<RoleOid>> {
    ids.iter().map(|id| decode_role_oid(ctx, id)).collect()
}

pub(crate) fn decode_scope_oids(ctx: &Context<'_>, ids: &[ID]) -> Result<Vec<ScopeOid>> {
    ids.iter().map(|id| decode_scope_oid(ctx, id)).collect()
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptyMutation, EmptySubscription, Object, Schema, Value};
    use identity_application::error::codes::graphql;
    use identity_domain::global_id::{GlobalId, kind};
    use uuid::Uuid;

    use super::{decode_global_id, encode_global_id};

    struct Query;

    #[Object]
    impl Query {
        async fn roundtrip_user(
            &self,
            ctx: &async_graphql::Context<'_>,
            id: async_graphql::ID,
        ) -> async_graphql::Result<async_graphql::ID> {
            let decoded: GlobalId<kind::User> = decode_global_id(ctx, &id)?;
            Ok(encode_global_id(decoded))
        }
    }

    #[tokio::test]
    async fn encode_and_decode_global_id_roundtrips_and_rejects_invalid_inputs() {
        let schema = Schema::build(Query, EmptyMutation, EmptySubscription).finish();
        let user_id = GlobalId::<kind::User>::from_uuid(Uuid::new_v4());
        let encoded = encode_global_id(user_id);

        let response = schema
            .execute(format!(
                r#"{{ roundtripUser(id: "{}") }}"#,
                encoded.as_str()
            ))
            .await;
        assert!(response.errors.is_empty());
        assert_eq!(
            response.data.into_json().unwrap()["roundtripUser"],
            encoded.as_str()
        );

        let wrong_kind = encode_global_id(GlobalId::<kind::Client>::from_uuid(Uuid::new_v4()));
        for bad in [wrong_kind.as_str(), &Uuid::new_v4().to_string()] {
            let response = schema
                .execute(format!(r#"{{ roundtripUser(id: "{bad}") }}"#))
                .await;
            assert_eq!(response.errors.len(), 1);
            let extensions = response.errors[0].extensions.as_ref().unwrap();
            assert_eq!(
                extensions.get("code"),
                Some(&Value::from(
                    graphql::error::InvalidGlobalId.into_error().code()
                ))
            );
        }
    }
}
