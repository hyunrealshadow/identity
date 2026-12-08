use std::collections::{HashMap, HashSet};

use async_graphql::{Context, Guard, ID, Object, Result};
use identity_application::{
    audit::{AuditEventCountRequest, AuditEventPageRequest},
    authorization::ManagementTarget,
};
use identity_domain::{
    audit as domain,
    authorization::ManagementScope,
    client::{ClientOid, OpenIdConnectClient},
    pagination::cursor_kind,
    user::{User, UserOid},
};
use uuid::Uuid;

use super::types::{AuditEventNode, AuditEventOrder, PreloadedActor};
use crate::graphql::schema::{
    access::access,
    authorization::request_context,
    connection::{PageConnectionExt, TotalConnection, page_args},
    error::app_error,
    global_id::decode_audit_event_oid,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct AuditQuery;

#[Object]
impl AuditQuery {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::AuditRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::AuditRead))
    )]
    async fn audit_event(&self, ctx: &Context<'_>, id: ID) -> Result<Option<AuditEventNode>> {
        let oid = decode_audit_event_oid(ctx, &id)?;
        let request = request_context(ctx)?;
        let event = request
            .services()
            .audit_query()
            .find_event(oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(event.map(AuditEventNode::new))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::AuditRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::AuditRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    #[allow(clippy::too_many_arguments)]
    async fn audit_events(
        &self,
        ctx: &Context<'_>,
        #[graphql(validator(chars_max_length = 2048))] query: Option<String>,
        #[graphql(validator(chars_max_length = 100))] time_zone: Option<String>,
        order_by: Option<AuditEventOrder>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<TotalConnection<cursor_kind::AuditEvent, AuditEventNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        let order = order_by.unwrap_or_else(AuditEventOrder::default_order);

        let result = request
            .services()
            .audit_query()
            .list_events(AuditEventPageRequest {
                query: query.clone(),
                time_zone: time_zone.clone(),
                order: order.into(),
                first: page.first.map(|v| i32::try_from(v).unwrap_or(i32::MAX)),
                after: page.after,
                last: page.last.map(|v| i32::try_from(v).unwrap_or(i32::MAX)),
                before: page.before,
            })
            .await
            .map_err(|error| app_error(ctx, error))?;

        let want_users = connection_selects_actor(ctx, "user")
            && ManagementGuard::new(ManagementScope::UsersRead, ManagementTarget::instance())
                .check(ctx)
                .await
                .is_ok();
        let want_clients = connection_selects_actor(ctx, "client")
            && ManagementGuard::new(ManagementScope::ClientsRead, ManagementTarget::instance())
                .check(ctx)
                .await
                .is_ok();

        let preloaded_users: HashMap<Uuid, User> = if want_users {
            let user_oids = result
                .page
                .items
                .iter()
                .filter(|edge| edge.item.actor.kind == domain::AuditActorKind::User)
                .filter_map(|edge| edge.item.actor.oid)
                .collect::<HashSet<_>>()
                .into_iter()
                .map(UserOid::from_uuid)
                .collect::<Vec<_>>();
            if user_oids.is_empty() {
                HashMap::new()
            } else {
                request
                    .services()
                    .user_management()
                    .find_users(user_oids)
                    .await
                    .map_err(|error| app_error(ctx, error))?
                    .into_iter()
                    .map(|user| (user.oid.as_uuid(), user))
                    .collect()
            }
        } else {
            HashMap::new()
        };

        let preloaded_clients: HashMap<Uuid, OpenIdConnectClient> = if want_clients {
            let client_oids: Vec<ClientOid> = result
                .page
                .items
                .iter()
                .filter(|edge| edge.item.actor.kind == domain::AuditActorKind::Client)
                .filter_map(|edge| edge.item.actor.oid)
                .collect::<HashSet<_>>()
                .into_iter()
                .map(ClientOid::from_uuid)
                .collect();
            if client_oids.is_empty() {
                HashMap::new()
            } else {
                request
                    .services()
                    .client_management()
                    .find_clients(client_oids)
                    .await
                    .map_err(|error| app_error(ctx, error))?
                    .into_iter()
                    .map(|record| (record.client().oid.as_uuid(), record))
                    .collect()
            }
        } else {
            HashMap::new()
        };

        let snapshot_at = result.snapshot_at;
        result
            .page
            .into_total_connection(
                ctx,
                request
                    .services()
                    .audit_query()
                    .count_events(AuditEventCountRequest {
                        query,
                        time_zone,
                        snapshot_at: Some(snapshot_at),
                    }),
                |event| {
                    let preloaded = PreloadedActor {
                        user: event
                            .actor
                            .oid
                            .filter(|_| event.actor.kind == domain::AuditActorKind::User)
                            .and_then(|oid| preloaded_users.get(&oid).cloned()),
                        user_loaded: want_users,
                        client: event
                            .actor
                            .oid
                            .filter(|_| event.actor.kind == domain::AuditActorKind::Client)
                            .and_then(|oid| preloaded_clients.get(&oid).cloned()),
                        client_loaded: want_clients,
                    };
                    AuditEventNode::with_preloaded_actor(event, preloaded)
                },
            )
            .await
    }
}

fn connection_selects_actor(ctx: &Context<'_>, field_name: &str) -> bool {
    let look_ahead = ctx.look_ahead();
    look_ahead
        .field("edges")
        .field("node")
        .field("actor")
        .field(field_name)
        .exists()
        || look_ahead
            .field("nodes")
            .field("actor")
            .field(field_name)
            .exists()
}

#[cfg(test)]
mod tests {
    use async_graphql::{EmptySubscription, Request, Schema};

    use crate::graphql::schema::modules::{MutationRoot, QueryRoot};

    #[tokio::test]
    async fn schema_allows_audit_events_with_all_console_fields_at_first_100_within_complexity_limit()
     {
        let schema = Schema::build(
            QueryRoot::default(),
            MutationRoot::default(),
            EmptySubscription,
        )
        .limit_complexity(3000)
        .limit_depth(16)
        .finish();

        // Execute complexity analyzer on full Console AuditEventsQuery at first: 100.
        // Without a RequestContext it fails inside resolver AFTER complexity/depth validation passes,
        // so any complexity > 3000 would surface as a GraphQL parse/validation complexity error.
        let query = r#"
            query {
                auditEvents(first: 100, query: "category:management AND action:user_*", timeZone: "Asia/Shanghai", orderBy: OCCURRED_AT_DESC) {
                    totalCount
                    pageInfo {
                        hasPreviousPage
                        hasNextPage
                        startCursor
                        endCursor
                    }
                    edges {
                        cursor
                        node {
                            id
                            occurredAt
                            category
                            action
                            outcome
                            failureReason
                            actor {
                                kind
                                id
                                oid
                                label
                                user {
                                    id
                                    username
                                    email
                                    nickname
                                }
                                client {
                                    id
                                    name
                                    names {
                                        locale
                                        value
                                    }
                                }
                            }
                            target {
                                kind
                                id
                                oid
                                label
                            }
                            clientId
                            authMethods
                            ipAddress
                            userAgent
                            requestId
                            traceId
                            changes {
                                field
                                kind
                                oldValue
                                newValue
                                added
                                removed
                            }
                        }
                    }
                }
            }
        "#;

        let response = schema.execute(Request::new(query)).await;
        assert!(
            !response
                .errors
                .iter()
                .any(|err| err.message.contains("complex")),
            "unexpected complexity rejection at first=100: {:?}",
            response.errors
        );
    }
}
