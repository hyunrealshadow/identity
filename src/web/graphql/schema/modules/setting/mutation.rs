use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    setting::email::{
        SendTestEmailCommand, SendTestEmailTemplate, UpdateEmailDeliveryCommand,
        UpdateEmailTemplateCommand,
    },
};
use identity_domain::authorization::ManagementScope;

use super::{
    email::{
        SendTestEmailInput, SendTestEmailPayload, UpdateEmailDeliverySettingsInput,
        UpdateEmailPolicySettingsInput, UpdateEmailTemplateInput,
    },
    types::{
        InstanceSettingsPayload, UpdateAuthenticationSettingsInput, UpdateProtocolSettingsInput,
        UpdateSessionSettingsInput,
    },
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
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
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
            .update_protocol(&request_authority(ctx).await?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace the password policy and the password hashing cost. New hashing
    /// parameters apply as users next set or sign in with their password.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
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
            .update_authentication(&request_authority(ctx).await?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace session, recent authentication freshness, and sign-in flow
    /// lifetimes. Applies to newly issued sessions and new checks.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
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
            .update_session(&request_authority(ctx).await?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace how email is sent. Secrets left out keep their stored value
    /// while the authentication method stays the same.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
    )]
    async fn update_email_delivery_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailDeliverySettingsInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_delivery(
                &request_authority(ctx).await?,
                UpdateEmailDeliveryCommand {
                    enabled: input.enabled,
                    host: input.host,
                    port: i64::from(input.port),
                    security: input.security.into(),
                    sender_address: input.sender_address,
                    sender_name: input.sender_name,
                    authentication: input.authentication.into(),
                    expected_version: input.expected_version,
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace system email link/code lifetimes, resend interval, and send
    /// limits. Applies to newly sent emails and new checks.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
    )]
    async fn update_email_policy_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailPolicySettingsInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_policy(&request_authority(ctx).await?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace one email template in the given locales; every other locale
    /// uses its built-in template. Each template is rendered with sample
    /// values before it is saved.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
    )]
    async fn update_email_template(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailTemplateInput,
    ) -> Result<InstanceSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_template(
                &request_authority(ctx).await?,
                UpdateEmailTemplateCommand {
                    kind: input.kind.into(),
                    template: input.content.map(Into::into),
                    expected_version: input.expected_version,
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(InstanceSettingsPayload::new(result, client_mutation_id))
    }

    /// Send a short message with the stored delivery settings.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::SettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::SettingsWrite))
    )]
    async fn send_test_email(
        &self,
        ctx: &Context<'_>,
        input: SendTestEmailInput,
    ) -> Result<SendTestEmailPayload> {
        let request = request_context(ctx)?;
        request
            .services()
            .instance_setting()
            .send_test_email(SendTestEmailCommand {
                recipient: input.recipient,
                locale: input.locale,
                template: input.template.map(|template| SendTestEmailTemplate {
                    kind: template.kind.into(),
                    locale: template.locale,
                    scenario: template.scenario.map(Into::into),
                    content: template.content.into(),
                }),
            })
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(SendTestEmailPayload {
            sent: true,
            client_mutation_id: input.client_mutation_id,
        })
    }
}
