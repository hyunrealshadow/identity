//! PostgreSQL/SeaORM implementation of [`AuthorityQueryRepository`].
//!
//! Consolidates read-only management authority, live RBAC authorization state,
//! OAuth resource/scope catalog lookups, and cross-aggregate effective
//! permission projections.

mod effective;
mod rbac;

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use identity_domain::{
    authorization::{
        AccountPermission, AccountPermissionQuery, AccountRoleGrant, AccountRoleQuery,
        AuthorityQueryError, AuthorityQueryRepository, AuthorizationSource, ClientScopeAuthority,
        EffectivePermissionPageData, EffectivePermissionQuery, ManagementScope, OAuthResource,
        RbacAuthorizationState, RbacResourceState, ResourceOid, ScopeDescription,
        UserPermissionAuthority, UserRoleGrantPageData, UserRoleGrantQuery,
        is_trusted_management_permission,
    },
    client::model::ClientOid,
    oauth_grant::AccessTokenPrincipal,
    pagination::Page,
    protocol::API_RESOURCE,
    user::UserOid,
};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait, JoinType,
    QueryFilter, QueryOrder, QuerySelect, QueryTrait, RelationTrait, TransactionTrait,
    sea_query::Expr,
};
use serde_json::Value as JsonValue;
use uuid::Uuid;

use super::{
    super::{
        super::entity::{client, client_scope, resource, scope},
        client::load_client_scope_authority,
        localized,
        sql_support::begin_snapshot,
    },
    graph::{enabled_user_id, held_resource_scopes},
};

pub struct PgAuthorityQueryRepository {
    pub(super) db: DatabaseConnection,
}

impl PgAuthorityQueryRepository {
    #[must_use]
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

pub(super) fn storage(error: DbErr) -> AuthorityQueryError {
    AuthorityQueryError::Storage(Box::new(error))
}

pub(super) fn corrupt() -> AuthorityQueryError {
    AuthorityQueryError::CorruptRecord
}

/// Load the whole-user effective management authority.
///
/// Management scope rows must be enabled, `built_in = true`, carry the exact
/// trusted catalog code and match the trusted deterministic scope OID.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_user_permission_authority"))]
pub async fn load_user_permission_authority(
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
impl AuthorityQueryRepository for PgAuthorityQueryRepository {
    async fn find_user_permission_authority(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserPermissionAuthority>, AuthorityQueryError> {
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
    ) -> Result<Option<ClientScopeAuthority>, AuthorityQueryError> {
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

    async fn resource_state(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, AuthorityQueryError> {
        self.load_resource_state_snapshot(resource_uri).await
    }

    async fn authorization_state(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, AuthorityQueryError> {
        self.load_authorization_state_snapshot(user, resource_uri)
            .await
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "oauth_resource.find_by_uri"))]
    async fn find_resource_by_uri(
        &self,
        uri: &str,
    ) -> Result<Option<OAuthResource>, AuthorityQueryError> {
        let Some(resource) = resource::Entity::find()
            .filter(resource::Column::Uri.eq(uri))
            .one(&self.db)
            .await
            .map_err(storage)?
        else {
            return Ok(None);
        };
        let scopes = scope::Entity::find()
            .select_only()
            .column(scope::Column::Code)
            .filter(scope::Column::ResourceId.eq(resource.oid))
            .filter(scope::Column::Enabled.eq(true))
            .order_by_asc(scope::Column::Code)
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map_err(storage)?;
        Ok(Some(OAuthResource {
            uri: resource.uri,
            scopes,
            enabled: resource.enabled,
        }))
    }

    async fn client_scope_codes(
        &self,
        client: ClientOid,
        resource_uri: &str,
        principal: AccessTokenPrincipal,
    ) -> Result<Option<Vec<String>>, AuthorityQueryError> {
        let target_live = resource::Entity::find()
            .select_only()
            .expr(Expr::val(1))
            .filter(resource::Column::Uri.eq(resource_uri))
            .filter(resource::Column::Enabled.eq(true))
            .into_query();
        let mut scopes = client_scope::Entity::find()
            .select_only()
            .column(scope::Column::Code)
            .inner_join(client::Entity)
            .inner_join(scope::Entity)
            .join(JoinType::LeftJoin, scope::Relation::Resource.def())
            .filter(client::Column::Oid.eq(client.as_uuid()))
            .filter(client::Column::Enabled.eq(true))
            .filter(scope::Column::Enabled.eq(true))
            .filter(Expr::exists(target_live))
            .filter(
                Condition::any()
                    .add(scope::Column::ResourceId.is_null())
                    .add(
                        Condition::all()
                            .add(resource::Column::Enabled.eq(true))
                            .add(resource::Column::Uri.eq(resource_uri)),
                    ),
            )
            .order_by_asc(scope::Column::Code);
        if principal == AccessTokenPrincipal::Client {
            scopes = scopes.filter(client_scope::Column::ClientGranted.eq(true));
        }
        scopes
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map(Some)
            .map_err(storage)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "oauth_resource.client_protocol_scopes"))]
    async fn client_protocol_scope_codes(
        &self,
        client: ClientOid,
    ) -> Result<Option<Vec<String>>, AuthorityQueryError> {
        scope::Entity::find()
            .select_only()
            .column(scope::Column::Code)
            .inner_join(client_scope::Entity)
            .join(JoinType::InnerJoin, client_scope::Relation::Client.def())
            .filter(client::Column::Oid.eq(client.as_uuid()))
            .filter(client::Column::Enabled.eq(true))
            .filter(scope::Column::ResourceId.is_null())
            .filter(scope::Column::Enabled.eq(true))
            .order_by_asc(scope::Column::Code)
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map(Some)
            .map_err(storage)
    }

    async fn list_scope_names(&self) -> Result<Vec<String>, AuthorityQueryError> {
        self.scope_names(enabled_scopes()).await
    }

    async fn find_scope_descriptions(
        &self,
        names: &[&str],
    ) -> Result<Vec<ScopeDescription>, AuthorityQueryError> {
        self.scope_descriptions(enabled_scopes(), names).await
    }

    async fn list_scope_names_for_resources(
        &self,
        resources: &[String],
    ) -> Result<Vec<String>, AuthorityQueryError> {
        if resources.is_empty() {
            return self.list_scope_names().await;
        }
        let mut names = self
            .scope_names(enabled_scopes().filter(available_scopes(resources)))
            .await?;
        names.dedup();
        Ok(names)
    }

    async fn find_scope_descriptions_for_resources(
        &self,
        names: &[&str],
        resources: &[String],
    ) -> Result<Vec<ScopeDescription>, AuthorityQueryError> {
        if resources.is_empty() {
            return self.find_scope_descriptions(names).await;
        }
        self.scope_descriptions(enabled_scopes().filter(available_scopes(resources)), names)
            .await
    }

    async fn list_user_role_grants(
        &self,
        query: UserRoleGrantQuery,
    ) -> Result<UserRoleGrantPageData, AuthorityQueryError> {
        self.user_role_grant_list(query).await
    }

    async fn count_effective_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: ResourceOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        self.effective_count(user_oid, resource_oid, source).await
    }

    async fn list_effective_permissions(
        &self,
        query: EffectivePermissionQuery,
    ) -> Result<EffectivePermissionPageData, AuthorityQueryError> {
        self.effective_list(query).await
    }

    async fn count_account_roles(
        &self,
        user_oid: UserOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        self.account_role_count(user_oid, source).await
    }

    async fn list_account_roles(
        &self,
        query: AccountRoleQuery,
    ) -> Result<Page<AccountRoleGrant>, AuthorityQueryError> {
        self.account_role_list(query).await
    }

    async fn count_account_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: Option<ResourceOid>,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AuthorityQueryError> {
        self.account_permission_count(user_oid, resource_oid, source)
            .await
    }

    async fn list_account_permissions(
        &self,
        query: AccountPermissionQuery,
    ) -> Result<Page<AccountPermission>, AuthorityQueryError> {
        self.account_permission_list(query).await
    }
}

impl PgAuthorityQueryRepository {
    async fn scope_names(
        &self,
        select: sea_orm::Select<scope::Entity>,
    ) -> Result<Vec<String>, AuthorityQueryError> {
        select
            .select_only()
            .column(scope::Column::Code)
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map_err(storage)
    }

    async fn scope_descriptions(
        &self,
        select: sea_orm::Select<scope::Entity>,
        names: &[&str],
    ) -> Result<Vec<ScopeDescription>, AuthorityQueryError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        select
            .filter(scope::Column::Code.is_in(names.iter().copied()))
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(scope_description)
            .collect()
    }
}

fn enabled_scopes() -> sea_orm::Select<scope::Entity> {
    scope::Entity::find()
        .filter(scope::Column::Enabled.eq(true))
        .order_by_asc(scope::Column::Code)
}

fn available_scopes(resources: &[String]) -> Condition {
    Condition::any()
        .add(scope::Column::ResourceId.is_null())
        .add(
            scope::Column::ResourceId.in_subquery(
                resource::Entity::find()
                    .select_only()
                    .column(resource::Column::Oid)
                    .filter(resource::Column::Enabled.eq(true))
                    .filter(resource::Column::Uri.is_in(resources))
                    .into_query(),
            ),
        )
}

fn text_map(value: JsonValue) -> Result<BTreeMap<String, String>, AuthorityQueryError> {
    localized::decode_text(value)
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| (entry.locale, entry.value))
                .collect()
        })
        .map_err(|_| corrupt())
}

fn scope_description(model: scope::Model) -> Result<ScopeDescription, AuthorityQueryError> {
    Ok(ScopeDescription {
        code: model.code,
        name: model.name,
        names: text_map(model.names)?,
        description: model.description,
        descriptions: text_map(model.descriptions)?,
    })
}
