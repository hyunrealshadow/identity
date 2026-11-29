use crate::graphql::schema::access::access;
use async_graphql::{Context, ID, InputObject, Object, Result, connection::CursorType};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{ClientScopeAssignment, ScopeOid, SetClientScopesCommand},
};
use identity_domain::{
    authorization::ManagementScope,
    client::model::ClientOid,
    pagination::{PageInput, cursor_kind},
};
use uuid::Uuid;

use super::{
    super::{
        client::types::{ClientGlobalId, client_global_id},
        resource::support::{decode_oid, normalize_reason},
    },
    integration, types,
    types::{ScopeGlobalId, ScopeNode, ScopeOrder},
};
use crate::graphql::schema::{
    RequestContext,
    authorization::request_context,
    connection::{self, OpaqueCursor, define_connection},
    error::app_error,
    management_guard::ManagementGuard,
};

/// One page of the scopes assigned to a client, for `Client.scopes`.
pub(crate) async fn load_client_scopes(
    ctx: &Context<'_>,
    request: &RequestContext,
    client_oid: ClientOid,
    order: ScopeOrder,
    page: PageInput,
) -> Result<ClientScopeConnection> {
    let page = integration::list_client_scopes(request, client_oid, order.into(), page)
        .await
        .map_err(|error| app_error(ctx, error))?;
    let additional = connection::connection_total(ctx, async {
        request
            .state
            .services()
            .rbac_management()
            .count_client_scopes(client_oid)
            .await
            .map_err(|error| app_error(ctx, error))
    })
    .await?;
    Ok(ClientScopeConnection::from_page_edges(
        page,
        additional.total_count,
        |cursor, item| {
            Some(ClientScopeEdge {
                cursor,
                client_granted: item.client_granted,
                node: ScopeNode::new(item.scope),
            })
        },
    ))
}

// Scopes assigned to one client. Charged like `ScopeConnection`.
define_connection!(flat documented pub(crate) struct ClientScopeConnection, ClientScopeEdge, ScopeNode);

pub(crate) struct ClientScopeEdge {
    cursor: OpaqueCursor<cursor_kind::ClientScope>,
    client_granted: bool,
    node: ScopeNode,
}

#[Object]
impl ClientScopeEdge {
    /// The item at the end of the edge
    #[graphql(complexity = "child_complexity")]
    async fn node(&self) -> &ScopeNode {
        &self.node
    }

    /// Whether the client itself holds this scope. Every assignment bounds
    /// requests made on behalf of a user; only granted scopes are available
    /// to client-credentials access.
    #[graphql(complexity = 0)]
    async fn client_granted(&self) -> bool {
        self.client_granted
    }

    /// A cursor for use in pagination
    #[graphql(complexity = 0)]
    async fn cursor(&self) -> String {
        self.cursor.encode_cursor()
    }
}

#[derive(Clone, InputObject)]
pub(crate) struct ClientScopeAssignmentInput {
    pub scope_id: ID,
    /// Grant the scope to the client itself for client-credentials access.
    #[graphql(default)]
    pub client_granted: bool,
}

#[derive(Clone, InputObject)]
pub(crate) struct SetClientScopesInput {
    pub client_id: ID,
    #[graphql(validator(max_items = 1000))]
    pub scopes: Vec<ClientScopeAssignmentInput>,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(crate) struct ClientScopeSetPayload {
    client_id: ID,
    version: Uuid,
    scope_ids: Vec<ID>,
    client_granted_scope_ids: Vec<ID>,
    client_mutation_id: Option<String>,
}

#[Object]
impl ClientScopeSetPayload {
    async fn client_id(&self) -> &ID {
        &self.client_id
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    async fn scope_ids(&self) -> &[ID] {
        &self.scope_ids
    }

    /// Subset of `scopeIds` granted to the client itself.
    async fn client_granted_scope_ids(&self) -> &[ID] {
        &self.client_granted_scope_ids
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

#[derive(Default)]
pub(crate) struct ClientScopeMutation;

#[Object]
impl ClientScopeMutation {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ClientsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ClientsWrite))
    )]
    /// Replace every scope assignment of a client: API scopes and protocol
    /// scopes such as `openid`. Protocol scopes cannot be granted to the
    /// client itself.
    async fn set_client_scopes(
        &self,
        ctx: &Context<'_>,
        input: SetClientScopesInput,
    ) -> Result<ClientScopeSetPayload> {
        let SetClientScopesInput {
            client_id,
            scopes,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let client_oid = decode_oid::<ClientGlobalId>(ctx, &client_id)?;
        let scopes = scopes
            .iter()
            .map(|assignment| {
                decode_oid::<ScopeGlobalId>(ctx, &assignment.scope_id).map(|oid| {
                    ClientScopeAssignment {
                        scope_oid: ScopeOid(oid),
                        client_granted: assignment.client_granted,
                    }
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = integration::set_client_scopes(
            request,
            SetClientScopesCommand {
                client_oid,
                scopes,
                expected_version,
                reason,
                client_mutation_id: client_mutation_id.clone(),
            },
        )
        .await
        .map_err(|error| app_error(ctx, error))?;
        Ok(ClientScopeSetPayload {
            client_id: client_global_id(result.client_oid),
            version: result.version,
            scope_ids: result
                .scopes
                .iter()
                .map(|assignment| types::scope_global_id(assignment.scope_oid))
                .collect(),
            client_granted_scope_ids: result
                .scopes
                .iter()
                .filter(|assignment| assignment.client_granted)
                .map(|assignment| types::scope_global_id(assignment.scope_oid))
                .collect(),
            client_mutation_id,
        })
    }
}
