//! Application authorization policy for instance management.
//!
//! This is a pure policy surface consumed by later GraphQL Guards and mutation
//! use cases. It does not depend on SeaORM, HTTP or GraphQL. Adapters load the
//! current authority and pass it here.

use std::{
    collections::BTreeSet,
    fmt::{Debug as FmtDebug, Display, Formatter, Result as FmtResult},
    time::Duration,
};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use identity_domain::{
    authorization::{
        actor::{ActorContext, ActorPrincipal, HumanAuthenticationContext},
        authority::{ClientScopeAuthority, UserPermissionAuthority},
        catalog,
        catalog::{HumanAuthenticationRequirement, ManagementScope},
    },
    user::UserOid,
};

pub const DEFAULT_RECENT_AAL2_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementTargetKind {
    Instance,
    User,
    Client,
    Resource,
    Setting,
    Session,
}

impl ManagementTargetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::User => "user",
            Self::Client => "client",
            Self::Resource => "resource",
            Self::Setting => "setting",
            Self::Session => "session",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagementTarget {
    pub kind: ManagementTargetKind,
    pub oid: Uuid,
    /// Only meaningful for a user target. Set from authoritative state, never
    /// from client input.
    pub is_instance_owner: bool,
}

impl ManagementTarget {
    #[must_use]
    pub const fn instance() -> Self {
        Self {
            kind: ManagementTargetKind::Instance,
            oid: Uuid::nil(),
            is_instance_owner: false,
        }
    }

    #[must_use]
    pub const fn user(user: UserOid, is_instance_owner: bool) -> Self {
        Self {
            kind: ManagementTargetKind::User,
            oid: user.0,
            is_instance_owner,
        }
    }
}

/// Current authoritative management authority.
///
/// Human authority is the unified RBAC permission set. Machine authority is the
/// live `client_scope` ceiling for the GraphQL resource; it is not a grant row,
/// not a client-management switch and never borrows human RBAC or MFA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurrentManagementAuthority {
    UserPermissions(UserPermissionAuthority),
    ClientScopes(ClientScopeAuthority),
}

impl CurrentManagementAuthority {
    #[must_use]
    pub fn oid(&self) -> Uuid {
        match self {
            Self::UserPermissions(authority) => authority.user_oid.0,
            Self::ClientScopes(authority) => authority.client_oid,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ManagementAuthorizationRequest<'a> {
    pub actor: &'a ActorContext,
    pub token_scopes: &'a BTreeSet<ManagementScope>,
    pub required: ManagementScope,
    pub target: ManagementTarget,
    pub current_authority: Option<&'a CurrentManagementAuthority>,
    pub now: DateTime<Utc>,
    pub recent_aal2_ttl: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementAuthorizationDecision {
    pub scope: ManagementScope,
    pub grant_oid: Uuid,
    pub required_authentication: HumanAuthenticationRequirement,
}

#[derive(Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManagementAuthorizationError {
    #[error("a user or client principal is required")]
    MissingPrincipal,
    #[error("the token does not carry the required management scope: {required}")]
    InsufficientScope { required: ManagementScope },
    #[error("no current management grant authorizes this actor")]
    NoCurrentGrant,
    #[error(
        "the management scope is human-only and cannot be used by a machine principal: {scope}"
    )]
    HumanOnlyCapability { scope: ManagementScope },
    #[error("the user does not have the required management permission: {permission}")]
    PermissionNotAuthorized { permission: ManagementScope },
    #[error("this management scope requires AAL2 human authentication")]
    AuthenticationRequired {
        required: HumanAuthenticationRequirement,
    },
    #[error("this management scope requires recent AAL2 human authentication")]
    RecentAuthenticationRequired,
    #[error("the target is not permitted for this actor or scope")]
    TargetForbidden,
    #[error("the target describing an owner is invalid for this target kind")]
    InvalidTarget,
    #[error("the token contains an unknown reserved management scope: {scope}")]
    InvalidTokenScope { scope: String },
    #[error("the management authority record is internally inconsistent")]
    InconsistentAuthority,
    #[error("the token scope could not be authorized")]
    TokenScopeNotAuthorized,
}

impl FmtDebug for ManagementAuthorizationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        Display::fmt(self, formatter)
    }
}

/// Exact-match conversion of token scope names. Non-management scopes are
/// ignored here; unknown names with the reserved prefix are rejected.
pub fn parse_token_management_scopes<'a>(
    names: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeSet<ManagementScope>, ManagementAuthorizationError> {
    let mut scopes = BTreeSet::new();
    for name in names {
        if let Some(scope) = ManagementScope::from_name(name) {
            scopes.insert(scope);
        } else if catalog::is_reserved_management_name(name) {
            return Err(ManagementAuthorizationError::InvalidTokenScope {
                scope: name.to_owned(),
            });
        }
    }
    Ok(scopes)
}

/// Evaluate one management operation. The caller must pass authoritative
/// current state: a token scope only narrows the actor's live authority.
pub fn evaluate_management_authority(
    request: &ManagementAuthorizationRequest<'_>,
) -> Result<ManagementAuthorizationDecision, ManagementAuthorizationError> {
    let definition = request.required.definition();

    if request.target.is_instance_owner && request.target.kind != ManagementTargetKind::User {
        return Err(ManagementAuthorizationError::InvalidTarget);
    }

    // Checked after live authority: a token is only asked for a scope its
    // principal could obtain.
    let require_token_scope = || {
        if request.token_scopes.contains(&request.required) {
            Ok(())
        } else {
            Err(ManagementAuthorizationError::InsufficientScope {
                required: request.required,
            })
        }
    };

    let current = request
        .current_authority
        .ok_or(ManagementAuthorizationError::NoCurrentGrant)?;

    match (&request.actor.principal, current) {
        (
            ActorPrincipal::User {
                user_oid,
                authentication,
            },
            CurrentManagementAuthority::UserPermissions(authority),
        ) => {
            if authority.user_oid != *user_oid {
                return Err(ManagementAuthorizationError::NoCurrentGrant);
            }
            if !authority.authorizes(request.required) {
                return Err(ManagementAuthorizationError::PermissionNotAuthorized {
                    permission: request.required,
                });
            }
            require_token_scope()?;
            enforce_human_authentication(
                *authentication,
                definition.human_authentication,
                request.now,
                request.recent_aal2_ttl,
            )?;
            Ok(ManagementAuthorizationDecision {
                scope: request.required,
                grant_oid: authority.user_oid.0,
                required_authentication: definition.human_authentication,
            })
        }
        (
            ActorPrincipal::Client { client_oid },
            CurrentManagementAuthority::ClientScopes(authority),
        ) => {
            if authority.client_oid != *client_oid {
                return Err(ManagementAuthorizationError::NoCurrentGrant);
            }
            // The live ceiling is the only machine authority; it never borrows
            // human RBAC.
            if !authority.authorizes(request.required) {
                return Err(ManagementAuthorizationError::PermissionNotAuthorized {
                    permission: request.required,
                });
            }
            require_token_scope()?;
            if request.required.is_human_only() || !request.required.m2m_allowed() {
                return Err(ManagementAuthorizationError::HumanOnlyCapability {
                    scope: request.required,
                });
            }
            if request.target.is_instance_owner && request.required.is_owner_target_sensitive() {
                return Err(ManagementAuthorizationError::TargetForbidden);
            }
            // Machine principals never claim human AAL2. Eligibility is the
            // catalog's explicit machine allowance plus the live ceiling.
            Ok(ManagementAuthorizationDecision {
                scope: request.required,
                grant_oid: authority.client_oid,
                required_authentication: HumanAuthenticationRequirement::None,
            })
        }
        (ActorPrincipal::Client { .. }, CurrentManagementAuthority::UserPermissions(_))
        | (ActorPrincipal::User { .. }, CurrentManagementAuthority::ClientScopes(_)) => {
            Err(ManagementAuthorizationError::NoCurrentGrant)
        }
    }
}

fn enforce_human_authentication(
    authentication: HumanAuthenticationContext,
    required: HumanAuthenticationRequirement,
    now: DateTime<Utc>,
    recent_ttl: Duration,
) -> Result<(), ManagementAuthorizationError> {
    if required.requires_aal2() && !authentication.meets_aal2() {
        return Err(ManagementAuthorizationError::AuthenticationRequired { required });
    }
    if required.requires_recent_aal2() && !authentication.is_recent_aal2(now, recent_ttl) {
        return Err(ManagementAuthorizationError::RecentAuthenticationRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, time::Duration};

    use chrono::{TimeZone, Utc};
    use uuid::Uuid;

    use super::{
        CurrentManagementAuthority, ManagementAuthorizationError, ManagementAuthorizationRequest,
        ManagementTarget, evaluate_management_authority, parse_token_management_scopes,
    };
    use identity_domain::{
        authorization::{
            actor::{ActorContext, HumanAuthenticationContext, RequestId},
            authority::{ClientScopeAuthority, UserPermissionAuthority},
            catalog::{HumanAuthenticationRequirement, ManagementScope},
        },
        user::UserOid,
    };

    fn at(seconds: i64) -> chrono::DateTime<Utc> {
        Utc.timestamp_opt(seconds, 0).single().unwrap()
    }

    fn authority(
        user: UserOid,
        permissions: impl IntoIterator<Item = ManagementScope>,
    ) -> UserPermissionAuthority {
        UserPermissionAuthority::new(user, permissions)
    }

    fn actor(user: UserOid, assurance: HumanAuthenticationContext) -> ActorContext {
        ActorContext::for_user(user, assurance, RequestId::new("request-1").unwrap(), None)
    }

    fn request<'a>(
        actor: &'a ActorContext,
        token_scopes: &'a BTreeSet<ManagementScope>,
        required: ManagementScope,
        target: ManagementTarget,
        current: &'a CurrentManagementAuthority,
        now: chrono::DateTime<Utc>,
    ) -> ManagementAuthorizationRequest<'a> {
        ManagementAuthorizationRequest {
            actor,
            token_scopes,
            required,
            target,
            current_authority: Some(current),
            now,
            recent_aal2_ttl: Duration::from_secs(300),
        }
    }

    fn scopes(values: &[ManagementScope]) -> BTreeSet<ManagementScope> {
        values.iter().copied().collect()
    }

    #[test]
    fn read_permission_with_aal2_can_read_but_not_write() {
        let user = UserOid(Uuid::new_v4());
        let authority = authority(user, [ManagementScope::UsersRead]);
        let current = CurrentManagementAuthority::UserPermissions(authority);
        let actor = actor(user, HumanAuthenticationContext::aal2(Some(at(990))));
        let token = scopes(&[ManagementScope::UsersRead, ManagementScope::UsersWrite]);
        let decision = evaluate_management_authority(&request(
            &actor,
            &token,
            ManagementScope::UsersRead,
            ManagementTarget::instance(),
            &current,
            at(1_000),
        ))
        .unwrap();
        assert_eq!(decision.scope, ManagementScope::UsersRead);
        assert_eq!(
            evaluate_management_authority(&request(
                &actor,
                &token,
                ManagementScope::UsersWrite,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            )),
            Err(ManagementAuthorizationError::PermissionNotAuthorized {
                permission: ManagementScope::UsersWrite
            })
        );
    }

    #[test]
    fn recent_aal2_is_strict_for_sensitive_scope() {
        let user = UserOid(Uuid::new_v4());
        let authority = authority(user, [ManagementScope::SettingsWrite]);
        let current = CurrentManagementAuthority::UserPermissions(authority);
        let token = scopes(&[ManagementScope::SettingsWrite]);
        let old_aal2 = actor(user, HumanAuthenticationContext::aal2(Some(at(100))));
        assert_eq!(
            evaluate_management_authority(&request(
                &old_aal2,
                &token,
                ManagementScope::SettingsWrite,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            )),
            Err(ManagementAuthorizationError::RecentAuthenticationRequired)
        );
        let aal1 = actor(user, HumanAuthenticationContext::aal1(Some(at(999))));
        assert_eq!(
            evaluate_management_authority(&request(
                &aal1,
                &token,
                ManagementScope::SettingsWrite,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            )),
            Err(ManagementAuthorizationError::AuthenticationRequired {
                required: HumanAuthenticationRequirement::RecentAal2
            })
        );
    }

    #[test]
    fn machine_uses_live_client_scopes_without_human_rbac_or_mfa() {
        let client_oid = Uuid::new_v4();
        let authority = CurrentManagementAuthority::ClientScopes(ClientScopeAuthority::new(
            client_oid,
            [ManagementScope::UsersRead, ManagementScope::SettingsWrite],
        ));
        let actor =
            ActorContext::for_client(client_oid, RequestId::new("request-machine").unwrap(), None);
        let token = scopes(&[ManagementScope::UsersRead]);
        let request = ManagementAuthorizationRequest {
            actor: &actor,
            token_scopes: &token,
            required: ManagementScope::UsersRead,
            target: ManagementTarget::instance(),
            current_authority: Some(&authority),
            now: at(1_000),
            recent_aal2_ttl: Duration::from_secs(300),
        };
        let decision = evaluate_management_authority(&request).unwrap();
        assert_eq!(decision.grant_oid, client_oid);
        assert_eq!(
            decision.required_authentication,
            HumanAuthenticationRequirement::None
        );

        let human_only = scopes(&[ManagementScope::SettingsWrite]);
        let denied = ManagementAuthorizationRequest {
            token_scopes: &human_only,
            required: ManagementScope::SettingsWrite,
            ..request
        };
        assert_eq!(
            evaluate_management_authority(&denied),
            Err(ManagementAuthorizationError::HumanOnlyCapability {
                scope: ManagementScope::SettingsWrite
            })
        );
    }

    #[test]
    fn missing_token_scope_is_rejected() {
        let user = UserOid(Uuid::new_v4());
        let authority = authority(user, [ManagementScope::UsersRead]);
        let current = CurrentManagementAuthority::UserPermissions(authority);
        let actor = actor(user, HumanAuthenticationContext::aal2(Some(at(999))));
        let token = BTreeSet::new();
        assert_eq!(
            evaluate_management_authority(&request(
                &actor,
                &token,
                ManagementScope::UsersRead,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            )),
            Err(ManagementAuthorizationError::InsufficientScope {
                required: ManagementScope::UsersRead
            })
        );
    }

    #[test]
    fn a_scope_the_user_no_longer_holds_is_not_challenged_for() {
        let user = UserOid(Uuid::new_v4());
        let current = CurrentManagementAuthority::UserPermissions(authority(user, []));
        let actor = actor(user, HumanAuthenticationContext::aal2(Some(at(999))));
        assert_eq!(
            evaluate_management_authority(&request(
                &actor,
                &BTreeSet::new(),
                ManagementScope::UsersRead,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            )),
            Err(ManagementAuthorizationError::PermissionNotAuthorized {
                permission: ManagementScope::UsersRead
            })
        );
    }

    #[test]
    fn permission_holder_can_modify_recoverable_target_without_a_role_name() {
        // The actor's authority comes from an ordinary permission set. There is
        // no Owner/Admin role gate and no built-in group membership check.
        let actor_user = UserOid(Uuid::new_v4());
        let target = UserOid(Uuid::new_v4());
        let authority = authority(actor_user, [ManagementScope::UsersWrite]);
        let current = CurrentManagementAuthority::UserPermissions(authority);
        let actor = actor(actor_user, HumanAuthenticationContext::aal2(Some(at(999))));
        let token = scopes(&[ManagementScope::UsersWrite]);
        assert!(
            evaluate_management_authority(&request(
                &actor,
                &token,
                ManagementScope::UsersWrite,
                ManagementTarget::user(target, true),
                &current,
                at(1_000),
            ))
            .is_ok()
        );
    }

    #[test]
    fn a_token_follows_the_permissions_its_user_holds_now() {
        let user = UserOid(Uuid::new_v4());
        let actor = actor(user, HumanAuthenticationContext::aal2(Some(at(999))));
        let token = scopes(&[ManagementScope::UsersRead]);
        let evaluate = |permissions: &[ManagementScope]| {
            let current = CurrentManagementAuthority::UserPermissions(authority(
                user,
                permissions.iter().copied(),
            ));
            evaluate_management_authority(&request(
                &actor,
                &token,
                ManagementScope::UsersRead,
                ManagementTarget::instance(),
                &current,
                at(1_000),
            ))
        };
        assert!(evaluate(&[ManagementScope::UsersRead]).is_ok());
        assert_eq!(
            evaluate(&[ManagementScope::UsersWrite]),
            Err(ManagementAuthorizationError::PermissionNotAuthorized {
                permission: ManagementScope::UsersRead
            })
        );
        // Unrelated additions and a regrant leave the token usable.
        assert!(evaluate(&[ManagementScope::UsersRead, ManagementScope::UsersWrite]).is_ok());
    }

    #[test]
    fn token_scope_parser_rejects_unknown_reserved_names() {
        assert_eq!(
            parse_token_management_scopes(["management.user.read", "openid"]).unwrap(),
            scopes(&[ManagementScope::UsersRead])
        );
        assert_eq!(
            parse_token_management_scopes(["management.users"]),
            Err(ManagementAuthorizationError::InvalidTokenScope {
                scope: "management.users".to_owned()
            })
        );
    }
}
