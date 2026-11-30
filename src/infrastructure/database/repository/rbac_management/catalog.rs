//! Scope-catalog resolution helpers shared by RBAC write paths.

use identity_application::rbac::{RbacEntityKind, RbacManagementRepositoryError, ScopeOid};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use super::support::{corrupt, storage};
use crate::database::entity::scope;

#[derive(Debug, Clone)]
pub(crate) struct ResolvedScope {
    pub id: i64,
    pub oid: ScopeOid,
    /// Stable machine token persisted in `scope.code`.
    pub code: String,
    pub enabled: bool,
    /// `None` marks a protocol/identity scope.
    pub resource_id: Option<Uuid>,
}

pub(crate) async fn resolve_scopes<C: ConnectionTrait>(
    db: &C,
    scope_oids: &[ScopeOid],
) -> Result<Vec<ResolvedScope>, RbacManagementRepositoryError> {
    if scope_oids.is_empty() {
        return Ok(Vec::new());
    }
    let resolved: Vec<ResolvedScope> = scope::Entity::find()
        .filter(scope::Column::Oid.is_in(scope_oids.iter().map(|oid| oid.0)))
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|model| ResolvedScope {
            id: model.id,
            oid: ScopeOid(model.oid),
            code: model.code,
            enabled: model.enabled,
            resource_id: model.resource_id,
        })
        .collect();
    if resolved.len() != scope_oids.len() {
        return Err(RbacManagementRepositoryError::NotFound(
            RbacEntityKind::Scope,
        ));
    }
    // Preserve caller order and reject duplicate OIDs.
    let mut ordered = Vec::with_capacity(scope_oids.len());
    for requested in scope_oids {
        let scope = resolved
            .iter()
            .find(|scope| scope.oid == *requested)
            .cloned()
            .ok_or_else(corrupt)?;
        if ordered
            .iter()
            .any(|existing: &ResolvedScope| existing.oid == scope.oid)
        {
            return Err(RbacManagementRepositoryError::EmptyUpdate);
        }
        ordered.push(scope);
    }
    Ok(ordered)
}

/// A protocol/identity scope assignment is an exact, live definition owned by
/// no resource.
pub(crate) fn ensure_assignable_protocol_scope(
    scope: &ResolvedScope,
) -> Result<(), RbacManagementRepositoryError> {
    if scope.resource_id.is_some() || !scope.enabled || scope.code.contains('*') {
        return Err(RbacManagementRepositoryError::ScopeNotBusiness {
            scope: scope.code.clone(),
        });
    }
    Ok(())
}

/// A client API-scope assignment is an exact, live, resource-owned concrete
/// definition. Built-in definitions are assignable but remain immutable.
pub(crate) fn ensure_assignable_api_scope(
    scope: &ResolvedScope,
) -> Result<(), RbacManagementRepositoryError> {
    if scope.resource_id.is_none() || !scope.enabled || scope.code.contains('*') {
        return Err(RbacManagementRepositoryError::ScopeNotBusiness {
            scope: scope.code.clone(),
        });
    }
    Ok(())
}
