use async_graphql::{Context, Object, Result};
use identity_application::authorization::ManagementTarget;
use identity_domain::authorization::ManagementScope;

use super::types::{
    InstanceSettingsPayload, UpdateAuthenticationSettingsInput, UpdateProtocolSettingsInput,
    UpdateSessionSettingsInput,
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct SettingMutation;

#[Object]
impl SettingMutation {
    /// Replace the instance-wide OAuth and OpenID Connect protocol defaults.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ProtocolSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ProtocolSettingsWrite))
    )]
    async fn update_protocol_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateProtocolSettingsInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_protocol(&request_authority(ctx)?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace the password policy and the password hashing cost. New hashing
    /// parameters apply as users next set or sign in with their password.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::AuthenticationSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::AuthenticationSettingsWrite))
    )]
    async fn update_authentication_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateAuthenticationSettingsInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_authentication(&request_authority(ctx)?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace session, recent authentication freshness, and sign-in flow
    /// lifetimes. Applies to newly issued sessions and new checks.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SessionSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SessionSettingsWrite))
    )]
    async fn update_session_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateSessionSettingsInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_session(&request_authority(ctx)?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }
}
