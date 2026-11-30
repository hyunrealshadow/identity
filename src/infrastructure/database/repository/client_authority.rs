//! Live scope authority for a client principal at the first-party resource.

use identity_domain::{
    authorization::{
        ClientScopeAuthority, ManagementScope, PolicyVersion, is_trusted_management_permission,
    },
    client::model::ClientOid,
    openid_connect::API_RESOURCE,
};
use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect};
use std::collections::BTreeSet;
use uuid::Uuid;

use crate::database::{
    client_authorization_boundary,
    entity::{client, client_openid_connect, client_scope, resource, scope},
};

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_client_scope_authority"))]
pub(crate) async fn load_client_scope_authority<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
) -> Result<Option<ClientScopeAuthority>, DbErr> {
    let Some(client_id) = client_authorization_boundary::client_id_by_oid(db, client_oid).await?
    else {
        return Ok(None);
    };
    let scopes = scope::Entity::find()
        .select_only()
        .columns([scope::Column::Oid, scope::Column::Code])
        .inner_join(resource::Entity)
        .inner_join(client_scope::Entity)
        .filter(scope::Column::Enabled.eq(true))
        .filter(scope::Column::BuiltIn.eq(true))
        .filter(resource::Column::Enabled.eq(true))
        .filter(resource::Column::Uri.eq(API_RESOURCE))
        .filter(client_scope::Column::ClientId.eq(client_id))
        .filter(client_scope::Column::ClientGranted.eq(true))
        .into_tuple::<(Uuid, String)>()
        .all(db)
        .await?;
    let mut permissions = BTreeSet::new();
    for (oid, code) in scopes {
        if let Some(scope) = ManagementScope::from_name(&code) {
            if !is_trusted_management_permission(scope, oid, &code) {
                return Err(DbErr::Type("invalid built-in scope identity".to_owned()));
            }
            permissions.insert(scope);
        }
    }
    let (_, boundary) =
        client_authorization_boundary::client_boundary_fingerprint(db, client_id).await?;
    Ok(Some(ClientScopeAuthority {
        client_oid,
        permissions,
        boundary,
    }))
}

/// Lock the actual configured client while issuance keeps its existing active,
/// session, user and permanent-revocation checks. No management policy exists.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "lock_live_client_boundary"))]
pub(crate) async fn lock_live_client_boundary<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<(bool, PolicyVersion), DbErr> {
    client::Entity::find_by_id(client_id)
        .select_only()
        .column(client::Column::Id)
        .lock_shared()
        .into_tuple::<i64>()
        .one(db)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound("client is missing".to_owned()))?;
    let configured = client_openid_connect::Entity::find()
        .select_only()
        .column(client_openid_connect::Column::ClientId)
        .filter(client_openid_connect::Column::ClientId.eq(client_id))
        .lock_shared()
        .into_tuple::<i64>()
        .one(db)
        .await?
        .is_some();
    let (_, fingerprint) =
        client_authorization_boundary::client_boundary_fingerprint(db, client_id).await?;
    Ok((configured, fingerprint))
}
