//! Approval-time business RBAC clipping.
//!
//! The stored authorization request/code carries the exact clipped business
//! scope; unknown, unassigned or client-invalid
//! requests fail instead of silently falling back to the historical scope-only
//! path.

use std::collections::BTreeSet;

use identity_domain::{
    openid_connect::{AuthorizationRequestData, CodeChallengeMethod, ResponseType, ScopeSet},
    rbac::{RbacAuthorizationError, effective_scope_names},
    user::UserOid,
};
use tracing::Span;
use uuid::Uuid;

use crate::{
    error::{
        AppError,
        codes::{authorization, authorize, common},
    },
    observability::{BusinessEvent, EventValue},
    openid_connect::rbac as shared,
};

use super::AuthorizeService;

impl AuthorizeService {
    /// Clips business scopes for an approving human. Legacy resources and
    /// management requests are returned unchanged. A known requested business
    /// permission that the user cannot currently exercise is removed from the
    /// granted scope rather than granted by default.
    #[tracing::instrument(
        skip_all,
        name = "authorization.rbac.clip",
        fields(
            business_requested = tracing::field::Empty,
            business_granted = tracing::field::Empty
        )
    )]
    pub(super) async fn clip_rbac_for_approval(
        &self,
        request: &AuthorizationRequestData,
        user_oid: Uuid,
    ) -> Result<AuthorizationRequestData, AppError> {
        let requested =
            ScopeSet::parse(&request.scope).map_err(authorize::error::ScopeInvalid::map_source())?;
        if requested.has_management_scopes() {
            // Management has its own clipping path.
            return Ok(request.clone());
        }
        let requested_business = shared::business_scope_names(&requested);
        // Only requests targeting a business resource are clipped here. The first-party GraphQL resource keeps account/session
        // self-service intrinsic and management on its own clipping path.
        let targets_rbac = !request.resources.is_empty()
            && self
                .provider_service
                .has_rbac_resource(&request.resources)
                .await?;
        if !targets_rbac && requested_business.is_empty() {
            return Ok(request.clone());
        }

        if request.resources.len() != 1 {
            return Err(common::error::InvalidTarget.into_error());
        }
        let resource_uri = &request.resources[0];

        // Business authorization is code + S256 PKCE only. Implicit/hybrid
        // response types are rejected here as well as during request parsing.
        if request.response_type != ResponseType::Code {
            return Err(
                authorize::error::ResponseTypeInvalid::new(&request.response_type).into_error(),
            );
        }
        if requested.has_api_scopes() {
            return Err(authorize::error::ScopeInvalid.into_error());
        }
        if request.code_challenge.as_deref().is_none_or(str::is_empty)
            || request.code_challenge_method != Some(CodeChallengeMethod::S256)
        {
            return Err(authorize::error::CodeChallengeMethodInvalid::new("S256").into_error());
        }

        // Re-read the live client and its current allowed scopes. A client
        // assignment change after request validation must not be bypassed by an
        // already stored request.
        let client_oid = Uuid::parse_str(&request.client_id)
            .map_err(authorize::error::StoredClientIdInvalid::map_source())?;
        let client = self
            .client_repo
            .find_by_oid(client_oid)
            .await
            .map_err(authorize::error::ClientLookupFailed::map_source())?
            .ok_or_else(|| authorize::error::ClientNotFound.into_error())?;

        let client_scopes = self
            .provider_service
            .client_scopes_for_resource(
                &client,
                resource_uri,
                identity_domain::client_authorization::AccessTokenPrincipal::User,
            )
            .await?;
        let unassigned = requested
            .names()
            .into_iter()
            .filter(|name| !client_scopes.contains(*name))
            .collect::<Vec<_>>();
        if !unassigned.is_empty() {
            return Err(
                authorize::error::ScopeNotAssignedToClient::new(unassigned.join(", ")).into_error(),
            );
        }

        // Re-resolve accepted scopes and permission mappings against live
        // resource state. Only a request that actually asks for business
        // scopes needs the full-coverage check; an identity-only request keeps
        // its protocol scopes.
        if !requested_business.is_empty() {
            let selection = self
                .provider_service
                .select_resources(&request.resources, &request.resources, &request.scope)
                .await?;
            if selection.scope != request.scope {
                return Err(common::error::InvalidTarget.into_error());
            }
        }

        let repository = self
            .rbac_authorization_repo
            .as_ref()
            .ok_or_else(|| authorization::error::RbacPolicyUnavailable.into_error())?;
        let state = repository
            .authorization_state(UserOid(user_oid), resource_uri)
            .await
            .map_err(rbac_authorization_error)?;
        if !state.user_enabled || state.user_locked {
            return Err(authorize::error::ImplicitUserNotFound.into_error());
        }
        // Never approve a resource that is no longer live.
        if !state.resource.enabled {
            return Err(common::error::InvalidTarget.into_error());
        }

        let requested_count = requested_business.len() as i64;
        let granted = if requested_business.is_empty() {
            // Identity-only access needs no business permission projection.
            BTreeSet::new()
        } else {
            let effective_scopes = effective_scope_names(&state)
                .map_err(authorize::error::ScopeInvalid::map_source())?;

            // Every requested business name must still be a known, enabled
            // permission of this resource. Missing mappings are configuration
            // or client errors and must not be silently dropped.
            for scope in &requested_business {
                if state.resource.enabled_permission_for_scope(scope).is_none() {
                    return Err(common::error::InvalidTarget.into_error());
                }
            }

            requested_business
                .into_iter()
                .filter(|scope| effective_scopes.contains(scope))
                .collect::<BTreeSet<_>>()
        };

        let mut clipped_request = request.clone();
        clipped_request.scope = shared::clip_scope(&requested, &granted);

        Span::current().record("business_requested", requested_count);
        Span::current().record("business_granted", granted.len() as i64);
        self.events.emit(
            BusinessEvent::audit("authorization.rbac.clipped")
                .outcome(if granted.is_empty() {
                    "empty"
                } else {
                    "granted"
                })
                .attribute("client_oid", EventValue::Text(client_oid.to_string()))
                .attribute("business_requested", EventValue::Integer(requested_count))
                .attribute(
                    "business_granted",
                    EventValue::Integer(granted.len() as i64),
                )
                .attribute(
                    "resource_oid",
                    EventValue::Text(state.resource.resource_oid.to_string()),
                ),
        );

        Ok(clipped_request)
    }
}

fn rbac_authorization_error(error: RbacAuthorizationError) -> AppError {
    match error {
        RbacAuthorizationError::UserNotFound => authorize::error::ImplicitUserNotFound.into_error(),
        RbacAuthorizationError::ResourceNotFound | RbacAuthorizationError::CorruptRecord => {
            common::error::InvalidTarget.into_error()
        }
        other @ RbacAuthorizationError::Storage(_) => {
            authorization::error::RbacPolicyUnavailable.with_source(other)
        }
    }
}
