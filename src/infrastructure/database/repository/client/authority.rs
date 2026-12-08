//! Live scope authority for a client principal at the first-party resource.

use std::collections::BTreeSet;

use identity_domain::{
    authorization::{ClientScopeAuthority, ManagementScope, is_trusted_management_permission},
    client::ClientOid,
    protocol::API_RESOURCE,
};
use sea_orm::{ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect};
use uuid::Uuid;

use crate::database::entity::{client, client_openid_connect, client_scope, resource, scope};

async fn enabled_client_id_by_oid<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
) -> Result<Option<i64>, DbErr> {
    client::Entity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(client_oid.as_uuid()))
        .filter(client::Column::Enabled.eq(true))
        .into_tuple::<i64>()
        .one(db)
        .await
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_client_scope_authority"))]
pub(crate) async fn load_client_scope_authority<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
) -> Result<Option<ClientScopeAuthority>, DbErr> {
    let Some(client_id) = enabled_client_id_by_oid(db, client_oid).await? else {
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
    Ok(Some(ClientScopeAuthority {
        client_oid,
        permissions,
    }))
}

/// Share-lock an enabled client and its protocol registration for issuance;
/// `false` when the client is disabled or has no registration.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "lock_live_client"))]
pub(crate) async fn lock_live_client<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<bool, DbErr> {
    let Some(_) = client::Entity::find_by_id(client_id)
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Enabled.eq(true))
        .lock_shared()
        .into_tuple::<i64>()
        .one(db)
        .await?
    else {
        return Ok(false);
    };
    let configured = client_openid_connect::Entity::find()
        .select_only()
        .column(client_openid_connect::Column::ClientId)
        .filter(client_openid_connect::Column::ClientId.eq(client_id))
        .lock_shared()
        .into_tuple::<i64>()
        .one(db)
        .await?
        .is_some();
    Ok(configured)
}
