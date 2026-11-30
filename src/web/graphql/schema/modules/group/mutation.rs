use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    rbac::{
        AddGroupMemberCommand, CreateGroupCommand, DeleteGroupCommand, GroupStateCommand,
        RemoveGroupMemberCommand, SetGroupRolesCommand, UpdateGroupCommand,
    },
};
use identity_domain::authorization::ManagementScope;

use super::types::{
    AddGroupMemberInput, CreateGroupInput, DeleteGroupPayload, GroupMemberPayload, GroupPayload,
    GroupRolesPayload, GroupStateInput, RemoveGroupMemberInput, SetGroupEnabledInput,
    SetGroupRolesInput, UpdateGroupInput,
};
use crate::graphql::schema::{
    access::access,
    authorization::{RecentAuthenticationGuard, request_authority, request_context},
    error::app_error,
    global_id::{decode_group_oid, decode_role_oids, decode_user_oid},
    management_guard::ManagementGuard,
    modules::resource::support::normalize_reason,
};

#[derive(Default)]
pub(crate) struct GroupMutation;

#[Object]
impl GroupMutation {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn create_group(
        &self,
        ctx: &Context<'_>,
        input: CreateGroupInput,
    ) -> Result<GroupPayload> {
        let CreateGroupInput {
            name,
            description,
            names,
            descriptions,
            reason,
            client_mutation_id,
        } = input;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .group_management()
            .create_group(
                &request_authority(ctx).await?,
                CreateGroupCommand {
                    name,
                    description,
                    names: super::super::localized::from_inputs(names),
                    descriptions: super::super::localized::from_inputs(descriptions),
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GroupPayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn update_group(
        &self,
        ctx: &Context<'_>,
        input: UpdateGroupInput,
    ) -> Result<GroupPayload> {
        let UpdateGroupInput {
            name,
            description,
            id,
            names,
            descriptions,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &id)?;
        let reason = reason.trim().to_owned();
        let request = request_context(ctx)?;
        let record = request
            .services()
            .group_management()
            .update_group(
                &request_authority(ctx).await?,
                UpdateGroupCommand {
                    name,
                    description,
                    group_oid,
                    names: names.map(super::super::localized::from_inputs),
                    descriptions: descriptions.map(super::super::localized::from_inputs),
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GroupPayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn set_group_enabled(
        &self,
        ctx: &Context<'_>,
        input: SetGroupEnabledInput,
    ) -> Result<GroupPayload> {
        let SetGroupEnabledInput {
            id,
            enabled,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &id)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let command = GroupStateCommand {
            group_oid,
            expected_version,
            reason,
            client_mutation_id: client_mutation_id.clone(),
        };
        let record = if enabled {
            request
                .services()
                .group_management()
                .enable_group(&request_authority(ctx).await?, command)
                .await
        } else {
            request
                .services()
                .group_management()
                .disable_group(&request_authority(ctx).await?, command)
                .await
        }
        .map_err(|error| app_error(ctx, error))?;
        Ok(GroupPayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupsDelete, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupsDelete)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn delete_group(
        &self,
        ctx: &Context<'_>,
        input: GroupStateInput,
    ) -> Result<DeleteGroupPayload> {
        let GroupStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &id)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .group_management()
            .delete_group(
                &request_authority(ctx).await?,
                DeleteGroupCommand {
                    group_oid,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(DeleteGroupPayload::new(
            result.group_oid,
            result.deleted,
            client_mutation_id,
        ))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupMembersWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupMembersWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn add_group_member(
        &self,
        ctx: &Context<'_>,
        input: AddGroupMemberInput,
    ) -> Result<GroupMemberPayload> {
        let AddGroupMemberInput {
            group_id,
            user_id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &group_id)?;
        let user_oid = decode_user_oid(ctx, &user_id)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .group_management()
            .add_group_member(
                &request_authority(ctx).await?,
                AddGroupMemberCommand {
                    group_oid,
                    user_oid,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GroupMemberPayload::new(result, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::GroupMembersWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::GroupMembersWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn remove_group_member(
        &self,
        ctx: &Context<'_>,
        input: RemoveGroupMemberInput,
    ) -> Result<GroupMemberPayload> {
        let RemoveGroupMemberInput {
            group_id,
            user_id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &group_id)?;
        let user_oid = decode_user_oid(ctx, &user_id)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .group_management()
            .remove_group_member(
                &request_authority(ctx).await?,
                RemoveGroupMemberCommand {
                    group_oid,
                    user_oid,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GroupMemberPayload::new(result, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::RoleAssignmentsWrite, ManagementTarget::instance()).and(RecentAuthenticationGuard::aal2())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::RoleAssignmentsWrite)),
        directive = access::apply(RecentAuthenticationGuard::aal2().policy())
    )]
    async fn set_group_roles(
        &self,
        ctx: &Context<'_>,
        input: SetGroupRolesInput,
    ) -> Result<GroupRolesPayload> {
        let SetGroupRolesInput {
            group_id,
            role_ids,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let group_oid = decode_group_oid(ctx, &group_id)?;
        let role_oids = decode_role_oids(ctx, &role_ids)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let result = request
            .services()
            .group_management()
            .set_group_roles(
                &request_authority(ctx).await?,
                SetGroupRolesCommand {
                    group_oid,
                    role_oids,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GroupRolesPayload::new(result, client_mutation_id))
    }
}
