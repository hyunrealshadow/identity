use async_graphql::{Context, Object, Result};
use identity_application::authorization::ManagementTarget;
use identity_domain::authorization::ManagementScope;

use super::types::{EmailSettings, EmailTemplatePreview, EmailTemplatePreviewInput};
use crate::graphql::schema::{
    access::access, authorization::request_context, error::app_error,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct EmailQuery;

#[Object]
impl EmailQuery {
    /// Email delivery, policy and templates as currently stored.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailSettingsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailSettingsRead))
    )]
    async fn email_settings(&self, ctx: &Context<'_>) -> Result<Option<EmailSettings>> {
        let view = request_context(ctx)?
            .services()
            .instance_setting()
            .read_email()
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(Some(EmailSettings::from(view)))
    }

    /// Render a draft email template with sample values, without saving it.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::EmailSettingsRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::EmailSettingsRead))
    )]
    async fn email_template_preview(
        &self,
        ctx: &Context<'_>,
        input: EmailTemplatePreviewInput,
    ) -> Result<Option<EmailTemplatePreview>> {
        let rendered = request_context(ctx)?
            .services()
            .instance_setting()
            .preview_email_template(
                input.kind.into(),
                input.locale.as_deref(),
                input.scenario.map(Into::into),
                &input.content.into(),
            )
            .map_err(|error| app_error(ctx, error))?;
        Ok(Some(rendered.into()))
    }
}
