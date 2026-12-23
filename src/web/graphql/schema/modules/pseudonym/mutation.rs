use async_graphql::{Context, Object, Result};
use identity_application::authorization::ManagementTarget;
use identity_domain::authorization::ManagementScope;

use super::types::{
    GeneratePseudonymsInput, GeneratePseudonymsPayload, ResolvePseudonymInput,
    ResolvePseudonymPayload, decode_subject,
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct PseudonymMutation;

#[Object]
impl PseudonymMutation {
    /// Compute the pseudonyms of a user or session under every
    /// pseudonymization key that is not revoked, to search logs and traces
    /// with. Recorded in the security audit.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::PseudonymsConvert, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::PseudonymsConvert))
    )]
    async fn generate_pseudonyms(
        &self,
        ctx: &Context<'_>,
        input: GeneratePseudonymsInput,
    ) -> Result<GeneratePseudonymsPayload> {
        let subject = decode_subject(ctx, &input.id)?;
        let pseudonyms = request_context(ctx)?
            .services()
            .pseudonym()
            .generate(
                &request_authority(ctx)?,
                subject,
                input.client_mutation_id.as_deref(),
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(GeneratePseudonymsPayload::new(
            subject,
            pseudonyms,
            input.client_mutation_id,
        ))
    }

    /// Find the user or session a pseudonym from logs or traces stands for. A
    /// match is recorded in the security audit.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::PseudonymsConvert, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::PseudonymsConvert))
    )]
    async fn resolve_pseudonym(
        &self,
        ctx: &Context<'_>,
        input: ResolvePseudonymInput,
    ) -> Result<ResolvePseudonymPayload> {
        let resolved = request_context(ctx)?
            .services()
            .pseudonym()
            .resolve(
                &request_authority(ctx)?,
                &input.pseudonym,
                input.client_mutation_id.as_deref(),
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(ResolvePseudonymPayload::new(
            resolved,
            input.client_mutation_id,
        ))
    }
}
