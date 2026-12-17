use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget, key::management::ManagedKeyPageRequest,
};
use identity_domain::{authorization::ManagementScope, pagination::cursor_kind};

use super::types::{
    KeyFilter, KeyNode, RequestEncryptionKeyAlgorithm, SigningAlgorithm, SigningKeyAlgorithm,
};
use crate::graphql::schema::{
    access::access,
    authorization::request_context,
    connection::{PageConnectionExt, TotalConnection, page_args},
    error::app_error,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct KeyQuery;

#[Object]
impl KeyQuery {
    /// JWA algorithms a signing key can be added with, and the key each one
    /// generates.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn signing_key_algorithms(&self) -> Vec<SigningKeyAlgorithm> {
        identity_application::key::management::signing_key_algorithms()
            .into_iter()
            .map(SigningKeyAlgorithm::from)
            .collect()
    }

    /// Keys a request encryption key can be added as, and the JWE algorithms
    /// each one decrypts.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn request_encryption_key_algorithms(&self) -> Vec<RequestEncryptionKeyAlgorithm> {
        identity_application::key::management::request_encryption_key_algorithms()
            .iter()
            .copied()
            .map(RequestEncryptionKeyAlgorithm::from)
            .collect()
    }

    /// The effective instance-wide default signing algorithm for clients
    /// without an explicit override.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn default_signing_algorithm(
        &self,
        ctx: &Context<'_>,
    ) -> Result<Option<SigningAlgorithm>> {
        let request = request_context(ctx)?;
        Ok(request
            .services()
            .key_management()
            .default_signing_algorithm()
            .map(SigningAlgorithm::from))
    }

    /// Signing algorithms that currently have at least one active signing key.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead))
    )]
    async fn active_signing_algorithms(&self, ctx: &Context<'_>) -> Result<Vec<SigningAlgorithm>> {
        let request = request_context(ctx)?;
        let algorithms = request
            .services()
            .key_management()
            .active_signing_algorithms()
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(algorithms.into_iter().map(SigningAlgorithm::from).collect())
    }

    /// Signing and data encryption keys, newest first.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRead, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRead)),
        complexity = "crate::graphql::schema::connection::page_complexity(first, last, child_complexity)"
    )]
    async fn keys(
        &self,
        ctx: &Context<'_>,
        filter: Option<KeyFilter>,
        #[graphql(validator(minimum = 1, maximum = 100))] first: Option<i32>,
        after: Option<String>,
        #[graphql(validator(minimum = 1, maximum = 100))] last: Option<i32>,
        before: Option<String>,
    ) -> Result<TotalConnection<cursor_kind::Key, KeyNode>> {
        let page = page_args(ctx, first, after, last, before)?;
        let request = request_context(ctx)?;
        let filter = filter.unwrap_or_default().into_application();
        let service = request.services().key_management();
        let result = service
            .list(ManagedKeyPageRequest {
                filter: filter.clone(),
                page,
            })
            .await
            .map_err(|error| app_error(ctx, error))?;
        result
            .into_total_connection(ctx, service.count(filter), KeyNode::new)
            .await
    }
}
