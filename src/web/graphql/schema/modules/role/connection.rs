use super::user_role::{EffectivePermissionNode, EffectivePermissionVersionGuard};
use crate::graphql::schema::{
    access::{AccessPolicy, access},
    connection::define_connection,
};
use identity_domain::pagination::cursor_kind;
use uuid::Uuid;

// Charge loaded permission rows once, while nested relationship reads keep their own costs.
define_connection!(
    flat pub(crate) struct EffectivePermissionConnection,
    EffectivePermissionEdge,
    EffectivePermissionNode,
    total_attrs: [graphql(
        complexity = 0,
        guard = "EffectivePermissionVersionGuard",
        directive = access::apply(AccessPolicy::dynamic())
    )],
    fields: {
        #[graphql(
            complexity = 0,
            guard = "EffectivePermissionVersionGuard",
            directive = access::apply(AccessPolicy::dynamic())
        )]
        user_version: Uuid,
    }
);

define_connection!(
    simple_edge pub(crate) struct EffectivePermissionEdge,
    cursor_kind::EffectivePermission,
    EffectivePermissionNode
);
