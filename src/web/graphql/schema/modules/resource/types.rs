use crate::graphql::schema::scalar::DateTime;
use async_graphql::{
    Context, Enum, ID, InputObject, MaybeUndefined, Object, Result as GraphqlResult,
};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{
        ApiResourceRecord, ResourceFilter as ApplicationFilter, ResourceOrder as RbacResourceOrder,
    },
};
use identity_domain::authorization::ManagementScope;
pub(crate) use identity_domain::global_id::kind::Resource as ResourceGlobalId;
use uuid::Uuid;

use super::super::scope::{
    connection::ScopeConnection,
    query::load_scope_connection,
    types::{ScopeFilter, ScopeOrder},
};
use crate::graphql::schema::{
    access::access, authorization::request_context, connection::page_args,
    global_id::resource_global_id, management_guard::ManagementGuard,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "RbacResourceOrder")]
pub(crate) enum ResourceOrder {
    #[graphql(name = "CREATED_AT_ASC")]
    CreatedAtAsc,
    #[graphql(name = "CREATED_AT_DESC")]
    CreatedAtDesc,
    #[graphql(name = "NAME_ASC")]
    NameAsc,
    #[graphql(name = "NAME_DESC")]
    NameDesc,
    #[graphql(name = "URI_ASC")]
    UriAsc,
    #[graphql(name = "URI_DESC")]
    UriDesc,
}

impl ResourceOrder {
    pub(crate) const fn default_order() -> Self {
        Self::CreatedAtDesc
    }
}

#[derive(Clone, Default, InputObject)]
pub(crate) struct ResourceFilter {
    #[graphql(validator(chars_max_length = 255))]
    pub query: Option<String>,
    pub enabled: Option<bool>,
}

impl ResourceFilter {
    pub(crate) fn into_application(self) -> ApplicationFilter {
        ApplicationFilter {
            query: self.query,
            enabled: self.enabled,
        }
    }
}

pub(crate) struct ResourceNode {
    id: ID,
    record: ApiResourceRecord,
}

impl ResourceNode {
    pub(crate) fn new(record: ApiResourceRecord) -> Self {
        Self {
            id: resource_global_id(record.oid),
            record,
        }
    }
}

#[Object(name = "Resource")]
impl ResourceNode {
    pub(crate) async fn id(&self) -> &ID {
        &self.id
    }

    async fn uri(&self) -> &str {
        &self.record.uri
    }

    async fn name(&self) -> &str {
        &self.record.name
    }

    async fn enabled(&self) -> bool {
        self.record.enabled
    }

    /// Read-only projection derived from scope rows owned by this resource.
    async fn accepted_scopes(&self) -> &[String] {
        &self.record.accepted_scopes
    }

    /// UUID optimistic-lock version of the resource row.
    async fn version(&self) -> Uuid {
        self.record.version
    }

    async fn created_at(&self) -> DateTime {
        self.record.created_at.into()
    }

    async fn updated_at(&self) -> Option<DateTime> {
        self.record.updated_at.map(Into::into)
    }

    /// Canonical scopes owned by this resource. The name is retained for
    /// authorization meaning; nodes are `Scope` identities.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesRead)),
        complexity = "crate::graphql::schema::connection::nested_page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn permissions(
        &self,
        ctx: &Context<'_>,
        filter: Option<ScopeFilter>,
        order_by: Option<ScopeOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> GraphqlResult<ScopeConnection> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        let mut filter = filter.unwrap_or_default();
        filter.resource_id = Some(resource_global_id(self.record.oid));
        load_scope_connection(
            ctx,
            request,
            filter,
            order_by.unwrap_or_else(ScopeOrder::default_order),
            page,
        )
        .await
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct CreateResourceInput {
    #[graphql(validator(chars_min_length = 1, chars_max_length = 2048))]
    pub uri: String,
    #[graphql(validator(chars_min_length = 1, chars_max_length = 256))]
    pub name: String,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct UpdateResourceInput {
    pub id: ID,
    #[graphql(validator(chars_min_length = 1, chars_max_length = 256))]
    pub name: MaybeUndefined<String>,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(crate) struct ResourceStateInput {
    pub id: ID,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(crate) struct ResourcePayload {
    resource_id: ID,
    version: Uuid,
    resource: Option<ResourceNode>,
    client_mutation_id: Option<String>,
}

impl ResourcePayload {
    pub(crate) fn new(record: ApiResourceRecord, client_mutation_id: Option<String>) -> Self {
        Self {
            resource_id: resource_global_id(record.oid),
            version: record.version,
            resource: Some(ResourceNode::new(record)),
            client_mutation_id,
        }
    }
}

#[Object]
impl ResourcePayload {
    async fn resource_id(&self) -> &ID {
        &self.resource_id
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ResourcesRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ResourcesRead))
    )]
    async fn resource(&self) -> Option<&ResourceNode> {
        self.resource.as_ref()
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}
