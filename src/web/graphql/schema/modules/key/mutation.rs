use async_graphql::{Context, Object, Result};
use identity_application::{
    authorization::ManagementTarget,
    key::management::{
        CreateRequestEncryptionKeyCommand, CreateSigningKeyCommand, KeyLifecycleCommand,
        SetDefaultSigningAlgorithmCommand,
    },
};
use identity_domain::authorization::ManagementScope;

use super::types::{
    CreateRequestEncryptionKeyInput, CreateSigningKeyInput, KeyLifecycleInput, KeyPayload,
    RotateKeyPayload, SetDefaultSigningAlgorithmInput, SetDefaultSigningAlgorithmPayload,
    SigningAlgorithm,
};
use crate::graphql::schema::{
    access::{AccessPolicy, access},
    authorization::{request_authority, request_context},
    error::app_error,
    global_id::decode_key_oid,
    management_guard::ManagementGuard,
};

#[derive(Default)]
pub(crate) struct KeyMutation;

#[Object]
impl KeyMutation {
    /// Add a signing key with another algorithm. It becomes the newest active
    /// signing key; existing keys keep serving clients that ask for their
    /// algorithm.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysWrite))
    )]
    async fn create_signing_key(
        &self,
        ctx: &Context<'_>,
        input: CreateSigningKeyInput,
    ) -> Result<KeyPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let view = request
            .services()
            .key_management()
            .create_signing_key(
                &request_authority(ctx)?,
                CreateSigningKeyCommand {
                    algorithm: input.algorithm.into(),
                    key_algorithm: input.key_algorithm.map(Into::into),
                    set_as_default: input.set_as_default.unwrap_or(false),
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(KeyPayload::new(view, client_mutation_id))
    }

    /// Add a key that clients encrypt Request Objects to. Discovery offers
    /// request encryption only while such a key is active.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysWrite))
    )]
    async fn create_request_encryption_key(
        &self,
        ctx: &Context<'_>,
        input: CreateRequestEncryptionKeyInput,
    ) -> Result<KeyPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let view = request
            .services()
            .key_management()
            .create_request_encryption_key(
                &request_authority(ctx)?,
                CreateRequestEncryptionKeyCommand {
                    algorithm: input.algorithm,
                    key_algorithm: input.key_algorithm.into(),
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(KeyPayload::new(view, client_mutation_id))
    }

    /// Replace a key in use with a new key of the same algorithm. The old key
    /// retires: it keeps verifying signatures or decrypting existing data
    /// until it expires.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysWrite))
    )]
    async fn rotate_key(
        &self,
        ctx: &Context<'_>,
        input: KeyLifecycleInput,
    ) -> Result<RotateKeyPayload> {
        replace(ctx, input, false).await
    }

    /// Rotate a key in use and revoke it at once. Tokens it signed stop
    /// validating, data it protected can no longer be read, so sessions and
    /// tokens it protected end, and its historical pseudonyms can no longer be
    /// generated. Requires both key write and revoke permissions.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysWrite, ManagementTarget::instance()).and(ManagementGuard::new(ManagementScope::KeysRevoke, ManagementTarget::instance()))",
        directive = access::apply(rotate_and_revoke_policy())
    )]
    async fn rotate_and_revoke_key(
        &self,
        ctx: &Context<'_>,
        input: KeyLifecycleInput,
    ) -> Result<RotateKeyPayload> {
        replace(ctx, input, true).await
    }

    /// Revoke a key. An active signing, data protection or pseudonymization
    /// key needs another active key of its use; the last request encryption key can be revoked,
    /// which ends request encryption. An asymmetric key leaves the published
    /// key set; data protected by a data protection key can no longer be
    /// read, which ends the sessions and tokens it protected; pseudonyms made
    /// by a pseudonymization key can no longer be generated.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysRevoke, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysRevoke))
    )]
    async fn revoke_key(&self, ctx: &Context<'_>, input: KeyLifecycleInput) -> Result<KeyPayload> {
        let key_oid = decode_key_oid(ctx, &input.id)?;
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let view = request
            .services()
            .key_management()
            .revoke(
                &request_authority(ctx)?,
                KeyLifecycleCommand {
                    key_oid,
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(KeyPayload::new(view, client_mutation_id))
    }

    /// Set the instance-wide default signing algorithm for clients without an
    /// explicit override.
    #[graphql(
        guard = "ManagementGuard::new(ManagementScope::KeysWrite, ManagementTarget::instance())",
        directive = access::apply(ManagementGuard::policy(ManagementScope::KeysWrite))
    )]
    async fn set_default_signing_algorithm(
        &self,
        ctx: &Context<'_>,
        input: SetDefaultSigningAlgorithmInput,
    ) -> Result<SetDefaultSigningAlgorithmPayload> {
        let request = request_context(ctx)?;
        let client_mutation_id = input.client_mutation_id.clone();
        let algorithm = request
            .services()
            .key_management()
            .set_default_signing_algorithm(
                &request_authority(ctx)?,
                SetDefaultSigningAlgorithmCommand {
                    algorithm: input.algorithm.into(),
                    client_mutation_id: input.client_mutation_id,
                },
            )
            .await
            .map_err(|error| app_error(ctx, error))?;
        Ok(SetDefaultSigningAlgorithmPayload::new(
            SigningAlgorithm::from(algorithm),
            client_mutation_id,
        ))
    }
}

async fn replace(
    ctx: &Context<'_>,
    input: KeyLifecycleInput,
    revoke_previous: bool,
) -> Result<RotateKeyPayload> {
    let key_oid = decode_key_oid(ctx, &input.id)?;
    let request = request_context(ctx)?;
    let client_mutation_id = input.client_mutation_id.clone();
    let authority = request_authority(ctx)?;
    let service = request.services().key_management();
    let command = KeyLifecycleCommand {
        key_oid,
        client_mutation_id: input.client_mutation_id,
    };
    let (previous, successor) = if revoke_previous {
        service.rotate_and_revoke(&authority, command).await
    } else {
        service.rotate(&authority, command).await
    }
    .map_err(|error| app_error(ctx, error))?;
    Ok(RotateKeyPayload::new(
        previous,
        successor,
        client_mutation_id,
    ))
}

/// Both requirements of `rotateAndRevokeKey`, published as one policy.
fn rotate_and_revoke_policy() -> AccessPolicy {
    let mut policy = ManagementGuard::policy(ManagementScope::KeysWrite);
    policy
        .scopes
        .push(ManagementScope::KeysRevoke.name().to_owned());
    policy
}
