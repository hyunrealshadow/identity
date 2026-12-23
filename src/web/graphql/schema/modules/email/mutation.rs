use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    setting::email::{
        SendTestEmailCommand, SendTestEmailTemplate, UpdateEmailDeliveryCommand,
        UpdateEmailTemplateCommand,
    },
};
use identity_domain::authorization::ManagementScope;

use super::types::{
    EmailSettingsPayload, SendTestEmailInput, SendTestEmailPayload, SendTestEmailTemplateInput,
    UpdateEmailDeliverySettingsInput, UpdateEmailPolicySettingsInput, UpdateEmailTemplateInput,
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct EmailMutation;

#[Object]
impl EmailMutation {
    /// Replace how email is sent. Secrets left out keep their stored value
    /// while the authentication method stays the same.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailSettingsWrite))
    )]
    async fn update_email_delivery_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailDeliverySettingsInput,
    ) -> Result<EmailSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_delivery(
                &request_authority(ctx)?,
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
        Ok(EmailSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace system email link/code lifetimes, resend interval, and send
    /// limits. Applies to newly sent emails and new checks.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailSettingsWrite))
    )]
    async fn update_email_policy_settings(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailPolicySettingsInput,
    ) -> Result<EmailSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_policy(&request_authority(ctx)?, input.into_command())
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(EmailSettingsPayload::new(result, client_mutation_id))
    }

    /// Replace one email template in the given locales; every other locale
    /// uses its built-in template. Each template is rendered with sample
    /// values before it is saved.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailTemplatesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailTemplatesWrite))
    )]
    async fn update_email_template(
        &self,
        ctx: &Context<'_>,
        input: UpdateEmailTemplateInput,
    ) -> Result<EmailSettingsPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let result = request
            .services()
            .instance_setting()
            .update_email_template(
                &request_authority(ctx)?,
                UpdateEmailTemplateCommand {
                    kind: input.kind.into(),
                    template: input.content.map(Into::into),
                    expected_version: input.expected_version,
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(EmailSettingsPayload::new(result, client_mutation_id))
    }

    /// Send a short message with the stored delivery settings.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailSettingsWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailSettingsWrite))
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
                template: None,
            })
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(SendTestEmailPayload {
            sent: true,
            client_mutation_id: input.client_mutation_id,
        })
    }

    /// Send a template draft rendered with sample values, using the stored
    /// delivery settings.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailTemplatesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailTemplatesWrite))
    )]
    async fn send_test_email_template(
        &self,
        ctx: &Context<'_>,
        input: SendTestEmailTemplateInput,
    ) -> Result<SendTestEmailPayload> {
        let template = input.template;
        request_context(ctx)?
            .services()
            .instance_setting()
            .send_test_email(SendTestEmailCommand {
                recipient: input.recipient,
                locale: input.locale,
                template: Some(SendTestEmailTemplate {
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
