//! Shared management-scope policy helpers for OAuth issuance.
//!
//! These helpers never infer authority from a scope name. They filter exact
//! trusted catalog entries against authoritative human RBAC state and the live
//! `client_scope` ceiling for the GraphQL resource. There is no separate
//! machine-management grant or client-management switch.

use identity_domain::{
    auth::AuthenticationContextClass,
    authorization::{authority::UserPermissionAuthority, catalog::ManagementScope},
    openid_connect::{API_RESOURCE, ScopeSet},
};

/// Use the session's effective class. Historical AMR values survive the
/// elevated session window and must never promote a lapsed session again.
#[must_use]
pub(crate) fn human_authentication_is_multi_factor(
    acr: Option<AuthenticationContextClass>,
) -> bool {
    acr.is_some_and(|acr| acr.satisfies(AuthenticationContextClass::MultiFactor))
}

/// Management requests must use the authorization code response and exactly
/// the single GraphQL resource. Empty, external and multi-resource requests are
/// rejected rather than silently scoped down.
#[must_use]
pub(crate) fn is_single_graphql_resource(resources: &[String]) -> bool {
    resources.len() == 1 && resources[0] == API_RESOURCE
}

/// Human authorization-code clipping. A missing effective permission authority
/// or a human authentication weaker than the catalog requirement yields an
/// empty set; it never falls back to all requested management scopes and never
/// consults a role name or built-in group membership.
#[must_use]
pub(crate) fn allowed_human_management_scopes(
    requested: &ScopeSet,
    authority: Option<&UserPermissionAuthority>,
    human_aal2: bool,
) -> Vec<ManagementScope> {
    let Some(authority) = authority else {
        return Vec::new();
    };
    let mut allowed = Vec::new();
    for scope in requested.management_scopes() {
        if !authority.authorizes(scope) {
            continue;
        }
        if scope.human_authentication().requires_aal2() && !human_aal2 {
            continue;
        }
        allowed.push(scope);
    }
    allowed
}

/// Replaces the management subset of a parsed scope with the exact clipped set
/// and keeps every non-management scope unchanged.
#[must_use]
pub(crate) fn clipped_scope(
    requested: &ScopeSet,
    granted_management: impl IntoIterator<Item = ManagementScope>,
) -> ScopeSet {
    let mut result = requested.clone();
    result.replace_management_scopes(granted_management);
    result
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use identity_domain::{
        authorization::{authority::UserPermissionAuthority, catalog::ManagementScope},
        openid_connect::ScopeSet,
        user::UserOid,
    };

    use super::{
        AuthenticationContextClass, allowed_human_management_scopes, clipped_scope,
        human_authentication_is_multi_factor, is_single_graphql_resource,
    };

    fn authority(
        permissions: impl IntoIterator<Item = ManagementScope>,
    ) -> UserPermissionAuthority {
        UserPermissionAuthority::new(UserOid(Uuid::new_v4()), permissions)
    }

    #[test]
    fn clipping_uses_exact_effective_permissions_and_never_role_names() {
        let requested = ScopeSet::parse(
            "openid management.user.read management.user.write management.setting.write",
        )
        .unwrap();
        assert_eq!(
            allowed_human_management_scopes(
                &requested,
                Some(&authority([ManagementScope::UsersRead])),
                true
            ),
            vec![ManagementScope::UsersRead]
        );
        assert_eq!(
            allowed_human_management_scopes(
                &requested,
                Some(&authority([
                    ManagementScope::UsersRead,
                    ManagementScope::UsersWrite
                ])),
                true
            ),
            vec![ManagementScope::UsersRead, ManagementScope::UsersWrite]
        );
    }

    #[test]
    fn missing_authority_or_aal1_yields_an_empty_management_set() {
        let requested = ScopeSet::parse("openid management.user.read").unwrap();
        assert!(allowed_human_management_scopes(&requested, None, true).is_empty());
        assert!(
            allowed_human_management_scopes(
                &requested,
                Some(&authority([ManagementScope::UsersRead])),
                false
            )
            .is_empty()
        );
        assert!(human_authentication_is_multi_factor(Some(
            AuthenticationContextClass::MultiFactor
        )));
        assert!(human_authentication_is_multi_factor(Some(
            AuthenticationContextClass::PhishingResistant
        )));
        assert!(!human_authentication_is_multi_factor(None));
        assert!(!human_authentication_is_multi_factor(Some(
            AuthenticationContextClass::SingleFactor
        )));
    }

    #[test]
    fn clipping_keeps_base_scopes_and_removes_unapproved_management() {
        let requested =
            ScopeSet::parse("openid profile management.user.read management.user.write").unwrap();
        let clipped = clipped_scope(&requested, [ManagementScope::UsersRead]);
        assert_eq!(
            clipped.to_scope_string(),
            "openid profile management.user.read"
        );
    }

    #[test]
    fn graphql_resource_must_be_the_only_target() {
        assert!(is_single_graphql_resource(&[
            "urn:identity:graphql".to_owned()
        ]));
        assert!(!is_single_graphql_resource(&[]));
        assert!(!is_single_graphql_resource(&[
            "urn:identity:graphql".to_owned(),
            "https://api.example.com".to_owned()
        ]));
    }
}
