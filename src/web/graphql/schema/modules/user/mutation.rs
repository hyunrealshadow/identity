use async_graphql::{Context, Guard, MaybeUndefined, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    error::codes::{common, graphql},
    user::management::{
        CreateUserCommand, RevokeUserSessionsCommand, SendUserInvitationCommand, UpdateUserCommand,
        UserPassword, UserPasswordResetResult, UserStateCommand,
    },
};
use identity_domain::{
    authorization::ManagementScope,
    global_id::GlobalId,
    user::{RequiredAction, UserOid},
};

use super::types::{
    CreateUserInput, CreateUserPayload, DeleteUserPayload, ResetUserPasswordPayload,
    RevokeUserSessionsInput, SendUserInvitationInput, SendUserInvitationPayload, UnlockUserInput,
    UpdateUserInput, UpdateUserPayload, UserStateInput, UserStatePayload, normalize_reason,
    optional_identifier, profile_patch,
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    global_id::decode_user_oid,
    management_guard::ManagementGuard,
    modules::session::SessionGlobalId,
};

#[derive(Default)]
pub(crate) struct UserManagementMutation;

#[Object]
impl UserManagementMutation {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn create_user(
        &self,
        ctx: &Context<'_>,
        input: CreateUserInput,
    ) -> Result<CreateUserPayload> {
        let CreateUserInput {
            username,
            email,
            password,
            send_invitation,
            profile,
            reason,
            client_mutation_id,
        } = input;
        let reason = reason_or_error(ctx, &reason)?;
        let profile = profile_patch(ctx, profile)?;
        let request = request_context(ctx)?;
        let user = request
            .services()
            .user_management()
            .create_user(
                &request_authority(ctx).await?,
                CreateUserCommand {
                    username,
                    email,
                    password: password.map(UserPassword::new),
                    send_invitation,
                    profile,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(CreateUserPayload::new(user, client_mutation_id))
    }

    /// Email a new link with which the user sets their first password. Only
    /// for a user without a password; it replaces any earlier link.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn send_user_invitation(
        &self,
        ctx: &Context<'_>,
        input: SendUserInvitationInput,
    ) -> Result<SendUserInvitationPayload> {
        let SendUserInvitationInput {
            id,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let (user, invitation) = request
            .services()
            .user_management()
            .send_user_invitation(
                &request_authority(ctx).await?,
                SendUserInvitationCommand {
                    user_oid: user,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(SendUserInvitationPayload::new(
            user,
            invitation,
            client_mutation_id,
        ))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn update_user(
        &self,
        ctx: &Context<'_>,
        input: UpdateUserInput,
    ) -> Result<UpdateUserPayload> {
        let UpdateUserInput {
            id,
            username,
            email,
            email_verified,
            required_actions,
            profile,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let required_actions =
            required_actions.map(|actions| actions.into_iter().map(RequiredAction::from).collect());
        let user = decode_user_oid(ctx, &id)?;
        let reason = reason.trim().to_owned();
        let username = identifier(username, ctx)?;
        let email = identifier(email, ctx)?;
        let profile = profile_patch(ctx, profile)?;

        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .update_user(
                &request_authority(ctx).await?,
                UpdateUserCommand {
                    user_oid: user,
                    username,
                    email,
                    email_verified,
                    required_actions,
                    profile,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UpdateUserPayload::new(user, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn enable_user(
        &self,
        ctx: &Context<'_>,
        input: UserStateInput,
    ) -> Result<UserStatePayload> {
        let UserStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .enable_user(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserStatePayload::new(user, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn disable_user(
        &self,
        ctx: &Context<'_>,
        input: UserStateInput,
    ) -> Result<UserStatePayload> {
        let UserStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .disable_user(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserStatePayload::new(user, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn unlock_user(
        &self,
        ctx: &Context<'_>,
        input: UnlockUserInput,
    ) -> Result<UserStatePayload> {
        let UnlockUserInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .unlock_user(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserStatePayload::new(user, client_mutation_id))
    }

    /// Replace the user's password with a generated temporary one, require a
    /// change at the next sign-in, and sign the user out everywhere.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn reset_user_password(
        &self,
        ctx: &Context<'_>,
        input: UserStateInput,
    ) -> Result<ResetUserPasswordPayload> {
        let UserStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let UserPasswordResetResult {
            user,
            temporary_password,
        } = request
            .services()
            .user_management()
            .reset_user_password(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(ResetUserPasswordPayload::new(
            user,
            temporary_password,
            client_mutation_id,
        ))
    }

    /// Remove the user's authenticator app, recovery codes and passkeys, and
    /// sign the user out everywhere. The user keeps the password.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn reset_user_mfa(
        &self,
        ctx: &Context<'_>,
        input: UserStateInput,
    ) -> Result<UserStatePayload> {
        let UserStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .reset_user_mfa(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserStatePayload::new(user, client_mutation_id))
    }

    /// Revoke sessions of the user with the grants issued from them.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn revoke_user_sessions(
        &self,
        ctx: &Context<'_>,
        input: RevokeUserSessionsInput,
    ) -> Result<UserStatePayload> {
        let RevokeUserSessionsInput {
            id,
            session_ids,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let sessions = session_ids
            .map(|ids| {
                ids.iter()
                    .map(|id| {
                        GlobalId::<SessionGlobalId>::decode(id.as_str())
                            .map(|id| id.oid())
                            .map_err(|_| app_error(ctx, graphql::error::InvalidSessionId))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .transpose()?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .revoke_user_sessions(
                &request_authority(ctx).await?,
                RevokeUserSessionsCommand {
                    user_oid: user,
                    sessions,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(UserStatePayload::new(user, client_mutation_id))
    }

    /// Delete a disabled user with its credentials, sessions and memberships.
    /// The audit log keeps its history.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::UsersWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::UsersWrite))
    )]
    async fn delete_user(
        &self,
        ctx: &Context<'_>,
        input: UserStateInput,
    ) -> Result<DeleteUserPayload> {
        let UserStateInput {
            id,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        let (user, reason) = state_fields(ctx, &id, &reason)?;
        let request = request_context(ctx)?;
        ManagementGuard::new(
            ManagementScope::UsersWrite,
            ManagementTarget::user(user, false),
        )
        .check(ctx)
        .await?;
        let user = request
            .services()
            .user_management()
            .delete_user(
                &request_authority(ctx).await?,
                UserStateCommand {
                    user_oid: user,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(DeleteUserPayload::new(&user, client_mutation_id))
    }
}

fn state_fields(
    ctx: &Context<'_>,
    id: &async_graphql::ID,
    reason: &str,
) -> Result<(UserOid, String)> {
    let user = decode_user_oid(ctx, id)?;
    let reason = reason_or_error(ctx, reason)?;
    Ok((user, reason))
}

fn identifier(value: MaybeUndefined<String>, ctx: &Context<'_>) -> Result<Option<String>> {
    optional_identifier(value).map_err(|_| app_error(ctx, common::error::ValidationFailed))
}

fn reason_or_error(ctx: &Context<'_>, reason: &str) -> Result<String> {
    normalize_reason(reason).ok_or_else(|| app_error(ctx, common::error::ValidationFailed))
}
