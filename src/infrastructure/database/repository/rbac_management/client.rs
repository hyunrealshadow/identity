//! Client API-scope delegation over the canonical `client_scope` relation.
//!
//! API-scope replacement is exact and only touches resource-owned scope rows;
//! protocol/identity assignments (`resource_id IS NULL`) are preserved. Built-in
//! definitions may be referenced but never edited here.

use std::collections::{BTreeMap, BTreeSet};

use identity_application::rbac::{
    ClientScopeAssignment, ClientScopeQuery, ClientScopeRecord, ClientScopeSetResult,
    RbacEntityKind, RbacManagementRepositoryError, RbacProtectedKind, ScopeOrder,
    SetClientScopesTransaction,
};
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::ManagementScope,
    client::model::ClientOid,
    pagination::{Page, PageItem, SortKey},
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use super::{
    RbacManagementRepositoryImpl,
    audit::scope_refs,
    catalog::{ensure_assignable_api_scope, ensure_assignable_protocol_scope, resolve_scopes},
    delegation,
    scope::to_record,
    support::{corrupt, not_found, storage},
};
use crate::database::{
    client_authorization_boundary,
    entity::{client, client_scope, scope},
    repository::{
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        management_authority::{append_guarded_audit, recheck_authority},
    },
};

fn assignments(client_oid: ClientOid) -> sea_orm::Select<client_scope::Entity> {
    client_scope::Entity::find()
        .inner_join(client::Entity)
        .filter(client::Column::Oid.eq(client_oid))
}

impl RbacManagementRepositoryImpl {
    #[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "client_scope.count"))]
    pub(crate) async fn client_scope_count(
        &self,
        client_oid: ClientOid,
    ) -> Result<u64, RbacManagementRepositoryError> {
        assignments(client_oid)
            .count(&self.db)
            .await
            .map_err(storage)
    }

    pub(crate) async fn client_scope_list(
        &self,
        query: ClientScopeQuery,
    ) -> Result<Page<ClientScopeRecord>, RbacManagementRepositoryError> {
        let column = match query.order {
            ScopeOrder::CreatedAtAsc | ScopeOrder::CreatedAtDesc => scope::Column::CreatedAt,
            ScopeOrder::CodeAsc | ScopeOrder::CodeDesc => scope::Column::Code,
        };
        let order = KeysetOrder::new(
            (scope::Entity, column),
            (scope::Entity, scope::Column::Id),
            query.order.is_descending(),
        );
        let rows = assignments(query.client_oid)
            .find_also_related(scope::Entity)
            .keyset(&order, &query.window)
            .map_err(storage)?
            .all(&self.db)
            .await
            .map_err(storage)?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|(assignment, scope)| {
            let scope = scope.ok_or_else(corrupt)?;
            let id = scope.id;
            let scope = to_record(scope)?;
            let cursor = match query.order {
                ScopeOrder::CreatedAtAsc | ScopeOrder::CreatedAtDesc => {
                    SortKey::created_at_id(scope.created_at, id)
                }
                ScopeOrder::CodeAsc | ScopeOrder::CodeDesc => {
                    SortKey::text_id(scope.code.clone(), id)
                }
            };
            Ok(PageItem {
                cursor,
                item: ClientScopeRecord {
                    scope,
                    client_granted: assignment.client_granted,
                },
            })
        })
    }

    pub(crate) async fn client_scope_set(
        &self,
        command: SetClientScopesTransaction,
    ) -> Result<ClientScopeSetResult, RbacManagementRepositoryError> {
        let txn = self.db.begin().await.map_err(storage)?;
        recheck_authority(
            &txn,
            &command.authority,
            ManagementScope::ClientsWrite,
            None,
        )
        .await?;
        let client = client::Entity::find()
            .filter(client::Column::Oid.eq(command.client_oid))
            .lock_exclusive()
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or_else(|| not_found(RbacEntityKind::Client))?;
        if client.built_in {
            return Err(RbacManagementRepositoryError::Protected(
                RbacProtectedKind::BuiltInClient,
            ));
        }
        let client_id = client.id;
        let current_version = client.version;
        if current_version != command.expected_version {
            return Err(RbacManagementRepositoryError::PolicyVersionStale { current_version });
        }
        let requested_oids = command
            .scopes
            .iter()
            .map(|assignment| assignment.scope_oid)
            .collect::<Vec<_>>();
        let scopes = resolve_scopes(&txn, &requested_oids).await?;
        let mut requested = BTreeMap::new();
        let mut protocol = BTreeSet::new();
        for (scope, assignment) in scopes.iter().zip(&command.scopes) {
            if scope.resource_id.is_none() {
                // Protocol/identity scopes describe what a signed-in user may
                // share; they confer no permission and a client never holds
                // one for itself.
                ensure_assignable_protocol_scope(scope)?;
                if assignment.client_granted {
                    return Err(RbacManagementRepositoryError::ClientGrantNotAllowed {
                        scope: scope.code.clone(),
                    });
                }
                protocol.insert(scope.id);
            } else {
                ensure_assignable_api_scope(scope)?;
                if assignment.client_granted && is_human_only_scope(&scope.code) {
                    return Err(RbacManagementRepositoryError::ClientGrantNotAllowed {
                        scope: scope.code.clone(),
                    });
                }
            }
            requested.insert(scope.id, assignment.client_granted);
        }
        // The submitted list is the complete assignment set, protocol and API
        // scopes alike.
        let current: BTreeMap<i64, bool> = client_scope::Entity::find()
            .filter(client_scope::Column::ClientId.eq(client_id))
            .order_by_asc(client_scope::Column::ScopeId)
            .all(&txn)
            .await
            .map_err(storage)?
            .into_iter()
            .map(|row| (row.scope_id, row.client_granted))
            .collect();
        let result_scopes = scopes
            .iter()
            .zip(&command.scopes)
            .map(|(scope, assignment)| ClientScopeAssignment {
                scope_oid: scope.oid,
                client_granted: assignment.client_granted,
            })
            .collect::<Vec<_>>();
        if current == requested {
            txn.commit().await.map_err(storage)?;
            return Ok(ClientScopeSetResult {
                client_oid: command.client_oid,
                version: current_version,
                scopes: result_scopes,
            });
        }
        // A new assignment, or a user-only assignment newly granted to the
        // client itself, extends authority and must stay within the actor's
        // own delegation ceiling.
        let extended = requested
            .iter()
            .filter(|(id, _)| !protocol.contains(*id))
            .filter(|(id, granted)| match current.get(*id) {
                None => true,
                Some(current_granted) => **granted && !*current_granted,
            })
            .map(|(id, _)| *id)
            .collect::<BTreeSet<_>>();
        delegation::ensure_delegable_permissions(&txn, &command.authority, &extended).await?;
        let added = requested
            .keys()
            .filter(|id| !current.contains_key(*id))
            .copied()
            .collect::<BTreeSet<_>>();
        let removed = current
            .keys()
            .filter(|id| !requested.contains_key(*id))
            .copied()
            .collect::<BTreeSet<_>>();
        let mut scope_changes = AuditChanges::new();
        scope_changes.delta(
            AuditField::Scopes,
            &scope_refs(&txn, &added).await?,
            &scope_refs(&txn, &removed).await?,
        );
        client_scope::Entity::delete_many()
            .filter(client_scope::Column::ClientId.eq(client_id))
            .exec(&txn)
            .await
            .map_err(storage)?;
        if !requested.is_empty() {
            client_scope::Entity::insert_many(requested.into_iter().map(
                |(scope_id, client_granted)| client_scope::ActiveModel {
                    client_id: Set(client_id),
                    scope_id: Set(scope_id),
                    client_granted: Set(client_granted),
                    ..Default::default()
                },
            ))
            .exec_without_returning(&txn)
            .await
            .map_err(storage)?;
        }
        let mut active: client::ActiveModel = client.into();
        active.version = Set(Uuid::new_v4());
        active.updated_at = Set(Some(chrono::Utc::now().into()));
        let version = active.update(&txn).await.map_err(storage)?.version;
        // Scope replacement is a real client boundary change. Withdraw every
        // prior artifact, including consumed code/RT parents, permanently.
        client_authorization_boundary::withdraw_client_authorizations(&txn, client_id)
            .await
            .map_err(storage)?;
        append_guarded_audit(
            &txn,
            &command.authority,
            AuditRecord::success(AuditAction::ClientScopeUpdate, command.client_oid)
                .changes(scope_changes),
        )
        .await?;
        txn.commit().await.map_err(storage)?;
        Ok(ClientScopeSetResult {
            client_oid: command.client_oid,
            version,
            scopes: result_scopes,
        })
    }
}

/// Human-only management scopes are never held by a client itself.
fn is_human_only_scope(code: &str) -> bool {
    ManagementScope::from_name(code).is_some_and(|scope| !scope.m2m_allowed())
}
