use std::{collections::BTreeSet, result::Result as StdResult};

use async_graphql::{Context, Guard, Result};
use chrono::Utc;
use identity_application::{
    authorization::ManagementAuthority,
    error::{
        AppError, StepUpChallenge,
        codes::{authorization, graphql},
    },
};
use identity_domain::{
    auth::{AuthenticationContextClass, authentication_is_fresh},
    authorization::{ManagementScope, PolicyVersion},
    openid_connect::ApiScope,
};

use super::{access::AccessPolicy, context::RequestContext, error::app_error};

pub(super) fn request_context<'a>(ctx: &'a Context<'_>) -> Result<&'a RequestContext> {
    ctx.data::<RequestContext>()
        .map_err(|_| app_error(ctx, graphql::error::AuthenticationContextUnavailable))
}

/// The authority of the current request for a management write.
pub(super) async fn request_authority(ctx: &Context<'_>) -> Result<ManagementAuthority> {
    management_authority(request_context(ctx)?)
        .await
        .map_err(|error| app_error(ctx, error))
}

/// Immutable request authority for every management write. The service never treats it
/// as proof and re-loads the live binding/grant in its transaction.
///
/// The authority carries only verified request facts: the authenticated actor,
/// the delegated management scopes and the optional management snapshot. None
/// of these values come from caller input.
async fn management_authority(
    request: &RequestContext,
) -> StdResult<ManagementAuthority, AppError> {
    let token_scopes = request
        .claims
        .scope
        .management_scopes()
        .into_iter()
        .collect::<BTreeSet<ManagementScope>>();
    if request.claims.client_oid.is_nil() {
        return Err(authorization::error::AuthorizationSnapshotExpired.into());
    }
    let (snapshot, boundary) = if request.claims.principal.is_machine() {
        // The transport validated this client credential. Capture its live
        // boundary here; the write transaction compares it under its locks.
        let current = request
            .services()
            .management_access()
            .client_scope_authority(request.claims.client_oid)
            .await?
            .ok_or_else(|| authorization::error::AuthorizationSnapshotExpired.into_error())?;
        (None, current.boundary)
    } else {
        let management = request
            .claims
            .management
            .as_ref()
            .filter(|data| !data.client_policy_version.is_nil())
            .ok_or_else(|| authorization::error::AuthorizationSnapshotExpired.into_error())?;
        let snapshot = management
            .to_snapshot()
            .map_err(|_| authorization::error::AuthorizationSnapshotExpired.into_error())?;
        (
            Some(snapshot),
            PolicyVersion(management.client_policy_version),
        )
    };
    Ok(ManagementAuthority::new(
        request.actor.clone(),
        token_scopes,
        snapshot,
        request.claims.client_oid,
        boundary,
    ))
}

/// Result of the principal-specific effective-permission adapter. The default
/// adapter never grants a management scope.
pub(crate) struct EffectivePermissionsView {
    pub requestable_scopes: Vec<String>,
    pub effective_scopes: Vec<String>,
}

/// Adapter port for the effective-permission repository lookup.
///
/// The parent injects an implementation backed by the unified RBAC
/// repository. This module deliberately does not depend on `AppServices`
/// internals: the absence of an injected provider means an ordinary
/// self-service principal with no management scopes.
#[async_trait::async_trait]
pub(crate) trait EffectivePermissionsProvider: Send + Sync {
    async fn effective_permissions(
        &self,
        request: &RequestContext,
    ) -> StdResult<EffectivePermissionsView, AppError>;
}

/// Requires a current user principal. The transport already rejects requests
/// without a valid token; this guard makes the resolver-level requirement
/// explicit and keeps machine principals from reaching self-service fields.
pub(super) struct UserPrincipalGuard;

impl Guard for UserPrincipalGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        request_context(ctx)?.user().map(|_| ())
    }
}

/// Requires one existing self-service scope.
pub(super) struct ScopeGuard {
    scope: ApiScope,
}

impl ScopeGuard {
    pub(crate) fn policy(scope: ApiScope) -> AccessPolicy {
        AccessPolicy::scope(scope)
    }

    pub(super) const fn new(scope: ApiScope) -> Self {
        Self { scope }
    }
}

impl Guard for ScopeGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        let request = request_context(ctx)?;
        if request.claims.scope.allows(self.scope) {
            return Ok(());
        }
        let scope = self.scope.name();
        Err(app_error(
            ctx,
            graphql::error::InsufficientScope::new(scope)
                .into_error()
                .with_required_scopes([scope]),
        ))
    }
}

/// Requires recent authentication, optionally at a specific ACR.
///
/// `aal2()` requires both AAL2 assurance and freshness within the elevated
/// window. The generic guard requires recent AAL1-or-better authentication
/// within the ordinary recent window.
pub(super) struct RecentAuthenticationGuard {
    required_acr: Option<AuthenticationContextClass>,
}

impl RecentAuthenticationGuard {
    pub(crate) fn policy(&self) -> AccessPolicy {
        AccessPolicy::recent(self.required_acr == Some(AuthenticationContextClass::MultiFactor))
    }

    pub(super) const fn new() -> Self {
        Self { required_acr: None }
    }

    pub(super) const fn aal2() -> Self {
        Self {
            required_acr: Some(AuthenticationContextClass::MultiFactor),
        }
    }
}

impl Default for RecentAuthenticationGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Guard for RecentAuthenticationGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        let request = request_context(ctx)?;
        let now = Utc::now().timestamp();
        let session_settings = request.state.services().session_settings().current();
        let max_age = if self.required_acr.is_some_and(|acr| acr.is_multi_factor()) {
            session_settings
                .elevated_authentication_lifetime()
                .as_secs()
        } else {
            session_settings.recent_authentication_lifetime().as_secs()
        };
        let fresh = request
            .claims
            .auth_time
            .is_some_and(|auth_time| authentication_is_fresh(auth_time, now, max_age));
        let acr_satisfied = match self.required_acr {
            Some(required) => request
                .claims
                .acr
                .is_some_and(|acr| acr.satisfies(required)),
            None => request.claims.acr.is_some(),
        };
        if fresh && acr_satisfied {
            return Ok(());
        }

        Err(app_error(
            ctx,
            graphql::error::RecentAuthenticationRequired
                .into_error()
                .with_step_up(StepUpChallenge {
                    acr: self.required_acr,
                    max_age_secs: Some(max_age),
                }),
        ))
    }
}

/// Dynamic recent-authentication requirement for account security changes.
///
/// The account only needs step-up when a second factor exists. The guard reads
/// the authoritative MFA/passkey state from the request-scoped services. It is
/// always composed with the required scope guard by the field declaration.
pub(super) struct MfaRecentAuthenticationGuard;

impl Guard for MfaRecentAuthenticationGuard {
    async fn check(&self, ctx: &Context<'_>) -> Result<()> {
        let request = request_context(ctx)?;
        let user_oid = request.user_oid()?;
        let has_mfa = request
            .state
            .services()
            .login()
            .has_second_factor(user_oid)
            .await
            .map_err(|error| app_error(ctx, error))?;
        if has_mfa {
            RecentAuthenticationGuard::aal2().check(ctx).await
        } else {
            RecentAuthenticationGuard::new().check(ctx).await
        }
    }
}
