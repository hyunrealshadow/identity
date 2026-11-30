use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{
        AssignUserRolesCommand, CreateRoleCommand, RevokeUserRolesCommand, RoleStateCommand,
        SetRolePermissionsCommand, UpdateRoleCommand,
    },
};
use identity_domain::authorization::ManagementScope;

use super::{
    types::{
        CreateRoleInput, RolePayload, RoleStateInput, SetRolePermissionsInput, UpdateRoleInput,
    },
    user_role::{AssignUserRolesInput, RevokeUserRolesInput, UserRolesPayload},
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    global_id::{decode_role_oid, decode_role_oids, decode_scope_oids, decode_user_oid},
    management_guard::ManagementGuard,
    modules::{localized::LocalizedMetadataInput, resource::support::normalize_reason},
};

#[derive(Default)]
pub(crate) struct RoleMutation;

#[Object]
impl RoleMutation {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesWrite))
    )]
    async fn create_role(&self, ctx: &Context<'_>, input: CreateRoleInput) -> Result<RolePayload> {
        let CreateRoleInput {
            name,
            description,
            names,
            descriptions,
            reason,
            client_mutation_id,
        } = input;
        let metadata = LocalizedMetadataInput {
            names,
            descriptions,
        }
        .into_domain(ctx)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .create_role(
                &request_authority(ctx).await?,
                CreateRoleCommand {
                    name,
                    description,
                    metadata: Some(metadata),
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(RolePayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesWrite))
    )]
    async fn update_role(&self, ctx: &Context<'_>, input: UpdateRoleInput) -> Result<RolePayload> {
        let UpdateRoleInput {
            name,
            description,
            id,
            names,
            descriptions,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let role_oid = decode_role_oid(ctx, &id)?;
        let names = names.map(super::super::localized::from_inputs);
        let descriptions = descriptions.map(super::super::localized::from_inputs);
        let reason = reason.trim().to_owned();
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .update_role(
                &request_authority(ctx).await?,
                UpdateRoleCommand {
                    name,
                    description,
                    role_oid,
                    names,
                    descriptions,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(RolePayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesWrite))
    )]
    async fn enable_role(&self, ctx: &Context<'_>, input: RoleStateInput) -> Result<RolePayload> {
        state(ctx, input, true).await
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesWrite))
    )]
    async fn disable_role(&self, ctx: &Context<'_>, input: RoleStateInput) -> Result<RolePayload> {
        state(ctx, input, false).await
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RolesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RolesWrite))
    )]
    async fn set_role_permissions(
        &self,
        ctx: &Context<'_>,
        input: SetRolePermissionsInput,
    ) -> Result<RolePayload> {
        let SetRolePermissionsInput {
            role_id,
            permission_ids,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let role_oid = decode_role_oid(ctx, &role_id)?;
        let scope_oids = decode_scope_oids(ctx, &permission_ids)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .set_role_permissions(
                &request_authority(ctx).await?,
                SetRolePermissionsCommand {
                    role_oid,
                    scope_oids,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(RolePayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RoleAssignmentsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RoleAssignmentsWrite))
    )]
    async fn assign_user_roles(
        &self,
        ctx: &Context<'_>,
        input: AssignUserRolesInput,
    ) -> Result<UserRolesPayload> {
        let AssignUserRolesInput {
            user_id,
            role_ids,
            expected_user_version,
            reason,
            client_mutation_id,
        } = input;
        let user_oid = decode_user_oid(ctx, &user_id)?;
        let role_oids = decode_role_oids(ctx, &role_ids)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .rbac_management()
            .assign_user_roles(
                &request_authority(ctx).await?,
                AssignUserRolesCommand {
                    user_oid,
                    role_oids,
                    expected_user_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserRolesPayload::new(result, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RoleAssignmentsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RoleAssignmentsWrite))
    )]
    async fn revoke_user_roles(
        &self,
        ctx: &Context<'_>,
        input: RevokeUserRolesInput,
    ) -> Result<UserRolesPayload> {
        let RevokeUserRolesInput {
            user_id,
            role_ids,
            expected_user_version,
            reason,
            client_mutation_id,
        } = input;
        let user_oid = decode_user_oid(ctx, &user_id)?;
        let role_oids = decode_role_oids(ctx, &role_ids)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .rbac_management()
            .revoke_user_roles(
                &request_authority(ctx).await?,
                RevokeUserRolesCommand {
                    user_oid,
                    role_oids,
                    expected_user_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserRolesPayload::new(result, client_mutation_id))
    }
}

async fn state(ctx: &Context<'_>, input: RoleStateInput, enabled: bool) -> Result<RolePayload> {
    let RoleStateInput {
        id,
        expected_version,
        reason,
        client_mutation_id,
    } = input;
    let role_oid = decode_role_oid(ctx, &id)?;
    let reason = normalize_reason(ctx, &reason)?;
    let request = request_context(ctx)?;
    let command = RoleStateCommand {
        role_oid,
        expected_version,
        reason,
        client_mutation_id: client_mutation_id.clone(),
    };
    let record = if enabled {
        request
            .services()
            .rbac_management()
            .enable_role(&request_authority(ctx).await?, command)
            .await
    } else {
        request
            .services()
            .rbac_management()
            .disable_role(&request_authority(ctx).await?, command)
            .await
    }
    .map_err(|error| app_error(ctx, error))?;
    Ok(RolePayload::new(record, client_mutation_id))
}
