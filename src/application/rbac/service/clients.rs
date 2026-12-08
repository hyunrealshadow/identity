use std::collections::BTreeMap;

use super::*;

use identity_domain::client::model::ClientOid;

use crate::rbac::client::{ClientScopeAssignment, ClientScopePage};

impl RbacManagementService {
    #[tracing::instrument(skip_all, name = "rbac.client_scope.count")]
    pub async fn count_client_scopes(&self, client_oid: ClientOid) -> Result<u64, AppError> {
        self.resources
            .count_client_scopes(client_oid)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.client_scopes.list")]
    pub async fn list_client_scopes(
        &self,
        request: ClientScopePageRequest,
    ) -> Result<ClientScopePage, AppError> {
        let order = request.order;
        let client_oid = request.client_oid;
        paginate::<cursor_kind::ClientScope, _, _, _, _>(
            self.data_protector.as_ref(),
            (order.as_u8(), client_oid.as_uuid()),
            request.page,
            |_, window| async move {
                self.resources
                    .list_client_scopes(ClientScopeQuery {
                        client_oid,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_repository_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "client.scopes.set")]
    pub async fn set_client_scopes(
        &self,
        authority: &ManagementAuthority,
        command: SetClientScopesCommand,
    ) -> Result<ClientScopeSetResult, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            if command.scopes.len() > MAX_SCOPE_ASSIGNMENTS {
                return Err(
                    rbac_codes::error::InvalidCollectionSize::new(MAX_SCOPE_ASSIGNMENTS)
                        .with_field("scopes"),
                );
            }
            let scopes = normalize_client_scope_assignments(command.scopes)?;
            let result = self
                .resources
                .set_client_scopes(SetClientScopesTransaction {
                    client_oid: command.client_oid,
                    scopes,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(|error| map_delegation_error(error, "scopes"))?;
            Ok(result)
        }
        .await;
        self.emit_result("client.scopes.set", &result, "client_oid");
        result
    }
}

/// Collapse exact duplicates; the same scope with conflicting grant flags is
/// ambiguous and rejected rather than silently resolved.
fn normalize_client_scope_assignments(
    scopes: Vec<ClientScopeAssignment>,
) -> Result<Vec<ClientScopeAssignment>, AppError> {
    let mut unique = BTreeMap::new();
    for assignment in scopes {
        match unique.insert(assignment.scope_oid, assignment.client_granted) {
            Some(previous) if previous != assignment.client_granted => {
                return Err(rbac_codes::error::ValidationFailed::new()
                    .field("scopes")
                    .with_field("scopes"));
            }
            _ => {}
        }
    }
    Ok(unique
        .into_iter()
        .map(|(scope_oid, client_granted)| ClientScopeAssignment {
            scope_oid,
            client_granted,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::normalize_client_scope_assignments;
    use crate::{
        error::code::AppErrorCode,
        error::codes::rbac::RbacErrorCode,
        rbac::{ScopeOid, client::ClientScopeAssignment},
    };

    fn assignment(scope_oid: ScopeOid, client_granted: bool) -> ClientScopeAssignment {
        ClientScopeAssignment {
            scope_oid,
            client_granted,
        }
    }

    #[test]
    fn duplicate_assignments_collapse_but_conflicting_grants_are_rejected() {
        let scope = ScopeOid::from_uuid(Uuid::new_v4());
        assert_eq!(
            normalize_client_scope_assignments(vec![
                assignment(scope, true),
                assignment(scope, true)
            ])
            .unwrap(),
            vec![assignment(scope, true)]
        );
        let error = normalize_client_scope_assignments(vec![
            assignment(scope, true),
            assignment(scope, false),
        ])
        .unwrap_err();
        assert_eq!(error.code(), RbacErrorCode::ValidationFailed.code());
    }
}
