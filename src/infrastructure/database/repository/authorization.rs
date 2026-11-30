//! SeaORM implementation of human management authorization persistence.
//!
//! Management authority is read from the unified user/group/role/scope graph.
//! A management scope is a canonical `scope` row owned by the GraphQL resource;
//! `role_permission` references `scope.id` directly. There is no separate
//! permission catalog, no client-management grant and no client-management
//! policy switch.

use super::authorization_graph::{enabled_user_id, held_resource_scopes};
use super::client_authority::load_client_scope_authority;
use super::sql_support::begin_snapshot;

use std::collections::BTreeSet;

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        authority::{
            ClientScopeAuthority, UserPermissionAuthority, is_trusted_management_permission,
        },
        catalog::ManagementScope,
        repository::{ManagementAuthorityRepository, ManagementRepositoryError},
    },
    client::model::ClientOid,
    openid_connect::API_RESOURCE,
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, QueryFilter, QuerySelect,
    TransactionTrait,
};
use uuid::Uuid;

use crate::database::entity::scope;

pub struct AuthorizationRepositoryImpl {
    db: DatabaseConnection,
}

impl AuthorizationRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage(error: DbErr) -> ManagementRepositoryError {
    ManagementRepositoryError::Storage(Box::new(error))
}

/// Load the whole-user effective management authority.
///
/// Reads only:
/// - an enabled user and its semantic authorization dependencies;
/// - active direct `user_role` rows;
/// - active `group_membership` -> enabled `user_group` ->
///   active `group_role` rows;
/// - enabled role, `role_permission`, canonical `scope`, and the exact
///   `urn:identity:graphql` resource.
///
/// Management scope rows must be enabled, `built_in = true`, carry the exact
/// trusted catalog code and match the trusted deterministic scope OID. A
/// database boolean, display name or role key alone never creates authority.
/// Business permissions and unknown scopes are ignored rather than promoted.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_user_permission_authority"))]
pub(crate) async fn load_user_permission_authority(
    txn: &DatabaseTransaction,
    user_oid: UserOid,
) -> Result<Option<UserPermissionAuthority>, DbErr> {
    let Some(user_id) = enabled_user_id(txn, user_oid).await? else {
        return Ok(None);
    };
    let held = held_resource_scopes(user_id, API_RESOURCE)
        .filter(scope::Column::Enabled.eq(true))
        .filter(scope::Column::BuiltIn.eq(true))
        .select_only()
        .columns([scope::Column::Oid, scope::Column::Code])
        .into_tuple::<(Uuid, String)>()
        .all(txn)
        .await?;
    let permissions = held
        .into_iter()
        .filter_map(|(oid, code)| {
            ManagementScope::from_name(&code)
                .filter(|scope| is_trusted_management_permission(*scope, oid, &code))
        })
        .collect::<BTreeSet<_>>();

    Ok(Some(UserPermissionAuthority {
        user_oid,
        permissions,
    }))
}

#[async_trait]
impl ManagementAuthorityRepository for AuthorizationRepositoryImpl {
    async fn find_user_permission_authority(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserPermissionAuthority>, ManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let authority = load_user_permission_authority(&txn, user_oid).await;
        match authority {
            Ok(authority) => {
                txn.commit().await.map_err(storage)?;
                Ok(authority)
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(storage(error))
            }
        }
    }

    async fn find_client_scope_authority(
        &self,
        client_oid: ClientOid,
    ) -> Result<Option<ClientScopeAuthority>, ManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        let result = load_client_scope_authority(&txn, client_oid)
            .await
            .map_err(storage);
        match result {
            Ok(authority) => {
                txn.commit().await.map_err(storage)?;
                Ok(authority)
            }
            Err(error) => {
                let _ = txn.rollback().await;
                Err(error)
            }
        }
    }
}
