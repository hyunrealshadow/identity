use super::*;
use crate::rbac::scope::{Scope, ScopeFilter};

impl RbacManagementService {
    #[tracing::instrument(skip_all, name = "rbac.scope.find")]
    pub async fn find_scope(&self, oid: ScopeOid) -> Result<Option<Scope>, AppError> {
        self.resources
            .find_scope(oid)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.count")]
    pub async fn count_scopes(&self, filter: ScopeFilter) -> Result<u64, AppError> {
        self.resources
            .count_scopes(normalize_scope_filter(filter)?)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.list")]
    pub async fn list_scopes(&self, request: ScopePageRequest) -> Result<ScopePage, AppError> {
        let filter = normalize_scope_filter(request.filter)?;
        let order = request.order;
        paginate::<cursor_kind::Scope, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                filter.query.clone(),
                filter.built_in,
                filter.enabled,
                filter.resource_oid.map(|oid| oid.as_uuid()),
                filter.role_oid.map(|oid| oid.as_uuid()),
                filter.api_only,
                filter.protocol_only,
            ),
            request.page,
            |_, window| {
                let filter = filter.clone();
                async move {
                    self.resources
                        .list_scopes(ScopeQuery {
                            filter,
                            order,
                            window,
                        })
                        .await
                        .map_err(map_repository_error)
                }
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.create")]
    pub async fn create_scope(
        &self,
        authority: &ManagementAuthority,
        command: CreateScopeCommand,
    ) -> Result<Scope, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let code = validate_new_scope_code(&command.code)?;
            let name = validate_scope_name(&command.name)?;
            let names = validate_scope_names(command.names)?;
            let description = validate_scope_description(&command.description, "description")?;
            let descriptions = validate_descriptions(command.descriptions)?;
            let record = self
                .resources
                .create_scope(CreateScopeTransaction {
                    scope_oid: ScopeOid::generate(),
                    resource_oid: command.resource_oid,
                    code,
                    name,
                    names,
                    description,
                    descriptions,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(record)
        }
        .await;
        self.emit_result("rbac.scope.create", &result, "scope_oid");
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.update")]
    pub async fn update_scope(
        &self,
        authority: &ManagementAuthority,
        command: UpdateScopeCommand,
    ) -> Result<Scope, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            if command.name.is_none()
                && command.names.is_none()
                && command.description.is_none()
                && command.descriptions.is_none()
            {
                return Err(rbac_codes::error::EmptyUpdate.into_error());
            }
            let name = command
                .name
                .as_deref()
                .map(validate_scope_name)
                .transpose()?;
            let names = command.names.map(validate_scope_names).transpose()?;
            let description = command
                .description
                .as_deref()
                .map(|value| validate_scope_description(value, "description"))
                .transpose()?;
            let descriptions = command
                .descriptions
                .map(validate_descriptions)
                .transpose()?;
            let record = self
                .resources
                .update_scope(UpdateScopeTransaction {
                    scope_oid: command.scope_oid,
                    name,
                    names,
                    description,
                    descriptions,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(record)
        }
        .await;
        self.emit_result("rbac.scope.update", &result, "scope_oid");
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.enable")]
    pub async fn enable_scope(
        &self,
        authority: &ManagementAuthority,
        command: ScopeStateCommand,
    ) -> Result<Scope, AppError> {
        self.set_scope_enabled(authority, command, true).await
    }

    #[tracing::instrument(skip_all, name = "rbac.scope.disable")]
    pub async fn disable_scope(
        &self,
        authority: &ManagementAuthority,
        command: ScopeStateCommand,
    ) -> Result<Scope, AppError> {
        self.set_scope_enabled(authority, command, false).await
    }

    async fn set_scope_enabled(
        &self,
        authority: &ManagementAuthority,
        command: ScopeStateCommand,
        enabled: bool,
    ) -> Result<Scope, AppError> {
        let action = if enabled {
            "rbac.scope.enable"
        } else {
            "rbac.scope.disable"
        };
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            let record = self
                .resources
                .set_scope_enabled(
                    ScopeStateTransaction {
                        scope_oid: command.scope_oid,
                        expected_version: command.expected_version,
                        authority: authority.clone(),
                    },
                    enabled,
                )
                .await
                .map_err(|error| map_delegation_error(error, "id"))?;
            Ok(record)
        }
        .await;
        self.emit_result(action, &result, "scope_oid");
        result
    }
}
