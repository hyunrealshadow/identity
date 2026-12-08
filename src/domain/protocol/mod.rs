//! Shared OAuth 2.0 / OpenID Connect protocol value objects and identifiers.

pub mod claim;
pub mod identifier;
pub mod oauth_error;
pub mod provider;
pub mod scope;
pub mod workload;

pub use claim::{JwtClaimNames, JwtTokenType, StandardScopes, TokenTypeIdentifiers};
pub use oauth_error::{OAuthErrorCode, OAuthErrorResponse, ParseOAuthErrorCodeError};
pub use provider::{
    ClaimType, OpenIdProviderMetadata, ParseClaimTypeError, ParseSubjectTypeError,
    ParseTokenEndpointAuthMethodError, SubjectType, TokenEndpointAuthMethod,
};
pub use scope::{
    API_RESOURCE, ApiScope, ResourceScopeCoverage, ScopeParseError, ScopeSet, is_scope_pattern,
    scope_pattern_matches,
};
pub use workload::{AuthenticatedWorkload, BuiltInWorkload, WorkloadAuthenticator};
