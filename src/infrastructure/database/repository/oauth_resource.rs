use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::{
    client::model::ClientOid,
    client_authorization::AccessTokenPrincipal,
    openid_connect::resource::{
        OAuthResource, OAuthResourceRepository, OAuthResourceRepositoryError,
    },
};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, JoinType, QueryFilter, QueryOrder,
    QuerySelect, RelationTrait,
};

use crate::database::{
    client_authorization_boundary,
    entity::{client, client_scope, resource, scope},
};

pub struct OAuthResourceRepositoryImpl {
    db: Arc<DatabaseConnection>,
}

impl OAuthResourceRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db: Arc::new(db) }
    }
}

fn storage_error(error: DbErr) -> OAuthResourceRepositoryError {
    OAuthResourceRepositoryError(error.to_string())
}

#[async_trait]
impl OAuthResourceRepository for OAuthResourceRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "oauth_resource.find_by_uri"))]
    async fn find_by_uri(
        &self,
        uri: &str,
    ) -> Result<Option<OAuthResource>, OAuthResourceRepositoryError> {
        let Some(resource) = resource::Entity::find()
            .filter(resource::Column::Uri.eq(uri))
            .one(self.db.as_ref())
            .await
            .map_err(storage_error)?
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
            .all(self.db.as_ref())
            .await
            .map_err(storage_error)?;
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
    ) -> Result<Option<Vec<String>>, OAuthResourceRepositoryError> {
        client_authorization_boundary::client_scope_codes(
            self.db.as_ref(),
            client,
            resource_uri,
            principal == AccessTokenPrincipal::Client,
        )
        .await
        .map(Some)
        .map_err(storage_error)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "oauth_resource.client_protocol_scopes"))]
    async fn client_protocol_scope_codes(
        &self,
        client: ClientOid,
    ) -> Result<Option<Vec<String>>, OAuthResourceRepositoryError> {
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
            .all(self.db.as_ref())
            .await
            .map(Some)
            .map_err(storage_error)
    }
}
