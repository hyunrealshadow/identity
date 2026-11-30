use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::{
    authorization::PolicyVersion,
    client::model::ClientOid,
    client_authorization::AccessTokenPrincipal,
    openid_connect::resource::{
        OAuthResource, OAuthResourceRepository, OAuthResourceRepositoryError,
    },
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr,
    EntityTrait, JoinType, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, RelationTrait,
    sea_query::ExprTrait,
};
use uuid::Uuid;

use crate::database::{
    client_authorization_boundary,
    entity::{client, client_authorization, client_scope, resource, scope},
    query::{json_path_text, json_text, jsonb_exists},
};

/// Permanently withdraw every authorization artifact whose target is exactly
/// this resource.
///
/// Artifacts identify their business resource through the serialized
/// `management` business snapshot (`resource_oid`/`resource_uri`) or through
/// the actual target URI list carried by access tokens, codes, refresh tokens,
/// device requests/relations, queued authorization requests (nested
/// `request.resources`) and pushed authorization requests (nested
/// `parameters.resources`). Consumed single-use parents and machine
/// `client_credentials` access tokens are updated too: the durable
/// `_authority_withdrawn` marker makes an enable/restore or semantic ABA cycle
/// unable to revive them. Matching is by exact OID/URI only, so credentials of
/// another client or resource are never touched.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(
        db.system = "postgresql",
        db.operation = "withdraw_resource_authorization_artifacts"
    )
)]
pub(crate) async fn withdraw_resource_authorization_artifacts(
    txn: &DatabaseTransaction,
    resource_oid: Uuid,
) -> Result<(), DbErr> {
    let Some(uri) = resource::Entity::find_by_id(resource_oid)
        .select_only()
        .column(resource::Column::Uri)
        .into_tuple::<String>()
        .one(txn)
        .await?
    else {
        return Ok(());
    };
    let data = (
        client_authorization::Entity,
        client_authorization::Column::Data,
    );
    let oid = resource_oid.to_string();
    client_authorization_boundary::withdraw_artifacts(
        txn,
        Condition::any()
            .add(json_path_text(data, &["management"], "resource_oid").eq(oid.clone()))
            .add(json_path_text(data, &["management"], "resource_uri").eq(uri.clone()))
            .add(json_text(data, "resource_oid").eq(oid))
            .add(json_text(data, "resource_uri").eq(uri.clone()))
            .add(jsonb_exists(data, &["resources"], uri.clone()))
            .add(jsonb_exists(data, &["request", "resources"], uri.clone()))
            .add(jsonb_exists(data, &["parameters", "resources"], uri)),
    )
    .await
}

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

async fn resource_exists<C: ConnectionTrait>(
    db: &C,
    uri: &str,
) -> Result<bool, OAuthResourceRepositoryError> {
    resource::Entity::find()
        .filter(resource::Column::Uri.eq(uri))
        .count(db)
        .await
        .map(|count| count > 0)
        .map_err(storage_error)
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
        let Some(client_id) =
            client_authorization_boundary::client_id_by_oid(self.db.as_ref(), client)
                .await
                .map_err(storage_error)?
        else {
            return Err(OAuthResourceRepositoryError("client not found".to_owned()));
        };
        if !resource_exists(self.db.as_ref(), resource_uri).await? {
            return Err(OAuthResourceRepositoryError(
                "resource not found".to_owned(),
            ));
        }
        client_authorization_boundary::client_scope_codes(
            self.db.as_ref(),
            client_id,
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
            .filter(client::Column::Oid.eq(client))
            .filter(scope::Column::ResourceId.is_null())
            .filter(scope::Column::Enabled.eq(true))
            .order_by_asc(scope::Column::Code)
            .into_tuple::<String>()
            .all(self.db.as_ref())
            .await
            .map(Some)
            .map_err(storage_error)
    }

    async fn client_authority_fingerprint(
        &self,
        client: ClientOid,
    ) -> Result<Option<PolicyVersion>, OAuthResourceRepositoryError> {
        let Some(client_id) =
            client_authorization_boundary::client_id_by_oid(self.db.as_ref(), client)
                .await
                .map_err(storage_error)?
        else {
            return Err(OAuthResourceRepositoryError("client not found".to_owned()));
        };
        let (_, fingerprint) =
            client_authorization_boundary::client_boundary_fingerprint(self.db.as_ref(), client_id)
                .await
                .map_err(storage_error)?;
        Ok(Some(fingerprint))
    }
}
