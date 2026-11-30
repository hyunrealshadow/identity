use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    error::codes::rbac,
    rbac::{CreateScopeCommand, ScopeStateCommand, UpdateScopeCommand},
};
use identity_domain::authorization::ManagementScope;

use super::{
    super::{
        localized::{self, LocalizedTextInput},
        resource::support::normalize_reason,
    },
    types::{CreateScopeInput, ScopePayload, ScopeStateInput, UpdateScopeInput},
};
use crate::graphql::schema::{
    access::access,
    authorization::{request_authority, request_context},
    error::app_error,
    global_id::{decode_resource_oid, decode_scope_oid},
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct ScopeMutation;

#[Object]
impl ScopeMutation {
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesWrite))
    )]
    async fn create_scope(
        &self,
        ctx: &Context<'_>,
        input: CreateScopeInput,
    ) -> Result<ScopePayload> {
        let CreateScopeInput {
            resource_id,
            code,
            name,
            names,
            description,
            descriptions,
            reason,
            client_mutation_id,
        } = input;
        let resource_oid = decode_resource_oid(ctx, &resource_id)?;
        check_localized(ctx, &names, &descriptions)?;
        let reason = normalize_reason(ctx, &reason)?;
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .create_scope(
                &request_authority(ctx).await?,
                CreateScopeCommand {
                    resource_oid,
                    code,
                    name,
                    names: localized::from_inputs(names),
                    description,
                    descriptions: localized::from_inputs(descriptions.unwrap_or_default()),
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(ScopePayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesWrite))
    )]
    async fn update_scope(
        &self,
        ctx: &Context<'_>,
        input: UpdateScopeInput,
    ) -> Result<ScopePayload> {
        let UpdateScopeInput {
            id,
            name,
            names,
            description,
            descriptions,
            expected_version,
            reason,
            client_mutation_id,
        } = input;
        check_optional_localized(ctx, &names, &descriptions)?;
        let scope_oid = decode_scope_oid(ctx, &id)?;
        let reason = normalize_reason(ctx, &reason)?;
        let descriptions = descriptions.map(localized::from_inputs);
        let names = names.map(localized::from_inputs);
        let request = request_context(ctx)?;
        let record = request
            .services()
            .rbac_management()
            .update_scope(
                &request_authority(ctx).await?,
                UpdateScopeCommand {
                    scope_oid,
                    name,
                    names,
                    description,
                    descriptions,
                    expected_version,
                    reason,
                    client_mutation_id: client_mutation_id.clone(),
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(ScopePayload::new(record, client_mutation_id))
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesWrite))
    )]
    async fn enable_scope(
        &self,
        ctx: &Context<'_>,
        input: ScopeStateInput,
    ) -> Result<ScopePayload> {
        state(ctx, input, true).await
    }

    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::ScopesWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::ScopesWrite))
    )]
    async fn disable_scope(
        &self,
        ctx: &Context<'_>,
        input: ScopeStateInput,
    ) -> Result<ScopePayload> {
        state(ctx, input, false).await
    }
}

async fn state(ctx: &Context<'_>, input: ScopeStateInput, enabled: bool) -> Result<ScopePayload> {
    let ScopeStateInput {
        id,
        expected_version,
        reason,
        client_mutation_id,
    } = input;
    let scope_oid = decode_scope_oid(ctx, &id)?;
    let reason = normalize_reason(ctx, &reason)?;
    let request = request_context(ctx)?;
    let command = ScopeStateCommand {
        scope_oid,
        expected_version,
        reason,
        client_mutation_id: client_mutation_id.clone(),
    };
    let record = if enabled {
        request
            .services()
            .rbac_management()
            .enable_scope(&request_authority(ctx).await?, command)
            .await
    } else {
        request
            .services()
            .rbac_management()
            .disable_scope(&request_authority(ctx).await?, command)
            .await
    }
    .map_err(|error| app_error(ctx, error))?;
    Ok(ScopePayload::new(record, client_mutation_id))
}

fn check_localized(
    ctx: &Context<'_>,
    names: &[LocalizedTextInput],
    descriptions: &Option<Vec<LocalizedTextInput>>,
) -> Result<()> {
    check_optional_localized(ctx, &Some(names.to_vec()), descriptions)
}

fn check_optional_localized(
    ctx: &Context<'_>,
    names: &Option<Vec<LocalizedTextInput>>,
    descriptions: &Option<Vec<LocalizedTextInput>>,
) -> Result<()> {
    for (field, len) in [
        ("names", names.as_ref().map(Vec::len)),
        ("descriptions", descriptions.as_ref().map(Vec::len)),
    ] {
        if len.is_some_and(|len| len > 20) {
            return Err(app_error(
                ctx,
                rbac::error::InvalidCollectionSize::new(20).with_field(field),
            ));
        }
    }
    Ok(())
}
