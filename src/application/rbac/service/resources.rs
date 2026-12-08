use super::*;

use identity_domain::{authorization::valid_resource_uri, openid_connect::API_RESOURCE};

impl RbacManagementService {
    #[tracing::instrument(skip_all, name = "rbac.resource.find")]
    pub async fn find_resource(&self, oid: ResourceOid) -> Result<Option<ApiResource>, AppError> {
        self.resources
            .find_resource(oid)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.resource.list")]
    pub async fn list_resources(
        &self,
        request: ResourcePageRequest,
    ) -> Result<ResourcePage, AppError> {
        let filter = normalize_resource_filter(request.filter)?;
        let order = request.order;
        paginate::<cursor_kind::Resource, _, _, _, _>(
            self.data_protector.as_ref(),
            (order.as_u8(), filter.query.clone(), filter.enabled),
            request.page,
            |_, window| {
                let filter = filter.clone();
                async move {
                    self.resources
                        .list_resources(ResourceQuery {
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

    #[tracing::instrument(skip_all, name = "rbac.resource.create")]
    pub async fn create_resource(
        &self,
        authority: &ManagementAuthority,
        command: CreateResourceCommand,
    ) -> Result<ApiResource, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let uri = command.uri.trim().to_owned();
            if !valid_resource_uri(&uri) {
                return Err(rbac_codes::error::InvalidResourceUri::new()
                    .uri(uri)
                    .with_field("uri"));
            }
            if uri == API_RESOURCE {
                return Err(rbac_codes::error::ReservedResourceProtected::new()
                    .resource(uri)
                    .with_field("uri"));
            }
            let name = validate_resource_name(&command.name)?;
            let resource_oid = ResourceOid::generate();
            let record = self
                .resources
                .create_resource(CreateResourceTransaction {
                    resource_oid,
                    uri,
                    name,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(record)
        }
        .await;
        self.emit_result("rbac.resource.create", &result, "resource_oid");
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.resource.update")]
    pub async fn update_resource(
        &self,
        authority: &ManagementAuthority,
        command: UpdateResourceCommand,
    ) -> Result<ApiResource, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            let name = command
                .name
                .as_deref()
                .map(validate_resource_name)
                .transpose()?;
            if name.is_none() {
                return Err(rbac_codes::error::EmptyUpdate.into_error());
            }
            let record = self
                .resources
                .update_resource(UpdateResourceTransaction {
                    resource_oid: command.resource_oid,
                    name,
                    expected_version: command.expected_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(record)
        }
        .await;
        self.emit_result("rbac.resource.update", &result, "resource_oid");
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.resource.enable")]
    pub async fn enable_resource(
        &self,
        authority: &ManagementAuthority,
        command: ResourceStateCommand,
    ) -> Result<ApiResource, AppError> {
        self.set_resource_enabled(authority, command, true).await
    }

    #[tracing::instrument(skip_all, name = "rbac.resource.disable")]
    pub async fn disable_resource(
        &self,
        authority: &ManagementAuthority,
        command: ResourceStateCommand,
    ) -> Result<ApiResource, AppError> {
        self.set_resource_enabled(authority, command, false).await
    }

    async fn set_resource_enabled(
        &self,
        authority: &ManagementAuthority,
        command: ResourceStateCommand,
        enabled: bool,
    ) -> Result<ApiResource, AppError> {
        let action = if enabled {
            "rbac.resource.enable"
        } else {
            "rbac.resource.disable"
        };
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;

            let record = self
                .resources
                .set_resource_enabled(
                    ResourceStateTransaction {
                        resource_oid: command.resource_oid,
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
        self.emit_result(action, &result, "resource_oid");
        result
    }
}
