//! Business RBAC scope boundaries.
//!
//! A business permission is a scope of an external API resource. Its code is
//! unique within that resource only, so it may repeat the spelling of a built-in
//! management or self-service scope without gaining its meaning. Protocol scopes
//! belong to no resource and are the one set of names it may not use.

use crate::protocol::{ApiScope, claim::StandardScopes};

pub const STANDARD_OIDC_SCOPES: &[&str] = &[
    StandardScopes::OPENID,
    StandardScopes::PROFILE,
    StandardScopes::EMAIL,
    StandardScopes::ADDRESS,
    StandardScopes::PHONE,
    StandardScopes::OFFLINE_ACCESS,
];

/// Self-service scopes of the built-in GraphQL resource and the selectors that
/// cover them.
pub const ACCOUNT_SELF_SERVICE_SCOPES: &[&str] = &[
    "self.*",
    ApiScope::SELF_READ,
    ApiScope::SELF_WRITE,
    "self.session.*",
    ApiScope::SESSION_READ,
    ApiScope::SESSION_REVOKE,
    ApiScope::PASSWORD_CHANGE,
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BusinessScopeBoundaryError {
    #[error("standard OIDC scope cannot be used as a business permission: {0}")]
    StandardOidcScope(String),
    #[error("invalid OAuth scope token for a business permission")]
    InvalidScopeToken,
}

/// Pure boundary rule used by permission creation and repository reference
/// checks. Exact names only; no prefix resolution.
pub fn validate_business_scope_reference(scope: &str) -> Result<(), BusinessScopeBoundaryError> {
    if !valid_scope_token(scope) || scope.contains('*') {
        return Err(BusinessScopeBoundaryError::InvalidScopeToken);
    }
    if STANDARD_OIDC_SCOPES.contains(&scope) {
        return Err(BusinessScopeBoundaryError::StandardOidcScope(
            scope.to_owned(),
        ));
    }
    Ok(())
}

#[must_use]
pub fn valid_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 255
        && scope
            .bytes()
            .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}

#[cfg(test)]
mod tests {
    use super::{BusinessScopeBoundaryError, validate_business_scope_reference};

    #[test]
    fn built_in_names_are_free_at_another_resource() {
        for scope in ["user.read", "client.write", "self.read"] {
            assert_eq!(validate_business_scope_reference(scope), Ok(()), "{scope}");
        }
    }

    #[test]
    fn protocol_scopes_are_rejected() {
        for scope in [
            "openid",
            "profile",
            "email",
            "offline_access",
            "phone",
            "address",
        ] {
            assert!(matches!(
                validate_business_scope_reference(scope),
                Err(BusinessScopeBoundaryError::StandardOidcScope(_))
            ));
        }
    }

    #[test]
    fn business_scopes_are_accepted_without_wildcard_confusion() {
        assert!(validate_business_scope_reference("orders.read").is_ok());
        assert!(validate_business_scope_reference("orders.write").is_ok());
        assert!(validate_business_scope_reference("profile.custom").is_ok());
        for scope in ["bad scope", "*", "orders.*"] {
            assert_eq!(
                validate_business_scope_reference(scope),
                Err(BusinessScopeBoundaryError::InvalidScopeToken),
                "{scope}"
            );
        }
    }
}
