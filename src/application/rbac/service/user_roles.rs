use super::*;

use crate::rbac::role::Role;

impl RbacManagementService {
    #[tracing::instrument(skip_all, name = "rbac.user_roles.list", fields(source = ?request.source))]
    pub async fn list_user_roles(
        &self,
        request: UserRolePageRequest,
    ) -> Result<UserRoleGrantPage, AppError> {
        let order = request.order;
        // The repository returns the page rows and the live version from one
        // REPEATABLE READ snapshot, so the version stays valid for the page
        // even when it is empty.
        paginate_versioned::<cursor_kind::UserRoleGrant, _, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                request.user_oid.as_uuid(),
                request.source.map(AuthorizationSource::as_u8),
                request.enabled,
            ),
            request.page,
            |_, window| async move {
                self.authority
                    .list_user_role_grants(UserRoleGrantQuery {
                        user_oid: request.user_oid,
                        source: request.source,
                        enabled: request.enabled,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_authority_query_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.role_users.list")]
    pub async fn list_role_users(
        &self,
        request: RoleUserPageRequest,
    ) -> Result<UserRolePage, AppError> {
        let order = request.order;
        paginate_versioned::<cursor_kind::UserRole, _, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                None::<uuid::Uuid>,
                Some(request.role_oid.as_uuid()),
                request.enabled,
            ),
            request.page,
            |_, window| async move {
                self.roles
                    .list_user_roles(UserRoleQuery {
                        user_oid: None,
                        role_oid: Some(request.role_oid),
                        enabled: request.enabled,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_repository_error)
            },
        )
        .await
    }

    /// Roles referenced by one page of relation edges.
    #[tracing::instrument(skip_all, name = "rbac.role.find_many")]
    pub async fn find_roles(&self, oids: Vec<RoleOid>) -> Result<Vec<Role>, AppError> {
        let oids = dedupe_batch_lookups(oids, |max| {
            rbac_codes::error::InvalidCollectionSize::new(max).into()
        })?;
        self.roles
            .find_roles(oids)
            .await
            .map_err(map_repository_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.account_roles.count", fields(source = ?source))]
    pub async fn count_account_roles(
        &self,
        user_oid: UserOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AppError> {
        self.authority
            .count_account_roles(user_oid, source)
            .await
            .map_err(map_authority_query_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.account_roles.list", fields(source = ?request.source))]
    pub async fn list_account_roles(
        &self,
        request: AccountRolePageRequest,
    ) -> Result<AccountRolePage, AppError> {
        let order = request.order;
        paginate::<cursor_kind::AccountRole, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                request.user_oid.as_uuid(),
                request.source.map(AuthorizationSource::as_u8),
            ),
            request.page,
            |_, window| async move {
                self.authority
                    .list_account_roles(AccountRoleQuery {
                        user_oid: request.user_oid,
                        source: request.source,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_authority_query_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.effective_permissions.count", fields(source = ?source))]
    pub async fn count_user_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: ResourceOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AppError> {
        self.authority
            .count_effective_permissions(user_oid, resource_oid, source)
            .await
            .map_err(map_authority_query_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.effective_permissions.list", fields(source = ?request.source))]
    pub async fn list_user_permissions(
        &self,
        request: EffectivePermissionPageRequest,
    ) -> Result<EffectivePermissionPage, AppError> {
        let order = request.order;
        paginate_versioned::<cursor_kind::EffectivePermission, _, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                request.user_oid.as_uuid(),
                request.resource_oid.as_uuid(),
                request.source.map(AuthorizationSource::as_u8),
            ),
            request.page,
            |_, window| async move {
                self.authority
                    .list_effective_permissions(EffectivePermissionQuery {
                        user_oid: request.user_oid,
                        resource_oid: request.resource_oid,
                        source: request.source,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_authority_query_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.account_permissions.count", fields(source = ?source))]
    pub async fn count_account_permissions(
        &self,
        user_oid: UserOid,
        resource_oid: Option<ResourceOid>,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, AppError> {
        self.authority
            .count_account_permissions(user_oid, resource_oid, source)
            .await
            .map_err(map_authority_query_error)
    }

    #[tracing::instrument(skip_all, name = "rbac.account_permissions.list", fields(source = ?request.source))]
    pub async fn list_account_permissions(
        &self,
        request: AccountPermissionPageRequest,
    ) -> Result<AccountPermissionPage, AppError> {
        let order = request.order;
        paginate::<cursor_kind::AccountPermission, _, _, _, _>(
            self.data_protector.as_ref(),
            (
                order.as_u8(),
                request.user_oid.as_uuid(),
                request.resource_oid.map(|oid| oid.as_uuid()),
                request.source.map(AuthorizationSource::as_u8),
            ),
            request.page,
            |_, window| async move {
                self.authority
                    .list_account_permissions(AccountPermissionQuery {
                        user_oid: request.user_oid,
                        resource_oid: request.resource_oid,
                        source: request.source,
                        order,
                        window,
                    })
                    .await
                    .map_err(map_authority_query_error)
            },
        )
        .await
    }

    #[tracing::instrument(skip_all, name = "rbac.user_roles.assign")]
    pub async fn assign_user_roles(
        &self,
        authority: &ManagementAuthority,
        command: AssignUserRolesCommand,
    ) -> Result<UserRoleMutationResult, AppError> {
        let result = async {
            let reason = validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let role_oids = dedupe_limit_roles(command.role_oids)?;
            let result = self
                .roles
                .assign_user_roles(AssignUserRolesTransaction {
                    user_oid: command.user_oid,
                    role_oids,
                    expected_user_version: command.expected_user_version,
                    reason,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(result)
        }
        .await;
        self.emit_result("rbac.user_roles.assign", &result, "user_oid");
        result
    }

    #[tracing::instrument(skip_all, name = "rbac.user_roles.revoke")]
    pub async fn revoke_user_roles(
        &self,
        authority: &ManagementAuthority,
        command: RevokeUserRolesCommand,
    ) -> Result<UserRoleMutationResult, AppError> {
        let result = async {
            validate_reason(&command.reason)?;
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let role_oids = dedupe_limit_roles(command.role_oids)?;
            let result = self
                .roles
                .revoke_user_roles(RevokeUserRolesTransaction {
                    user_oid: command.user_oid,
                    role_oids,
                    expected_user_version: command.expected_user_version,
                    authority: authority.clone(),
                })
                .await
                .map_err(map_repository_error)?;
            Ok(result)
        }
        .await;
        self.emit_result("rbac.user_roles.revoke", &result, "user_oid");
        result
    }
}
