use std::{collections::BTreeSet, error::Error, fmt, str::FromStr};

use crate::authorization::catalog::ManagementScope;

use super::claim::StandardScopes;

pub const API_RESOURCE: &str = "urn:identity:graphql";

#[derive(Debug, Clone, Copy)]
pub enum ResourceScopeCoverage {
    Any,
    All,
}

/// Account self-service scopes: what a user may do to their own account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApiScope {
    SelfWrite,
    SelfRead,
    SessionRevoke,
    SessionRead,
    PasswordChange,
}

impl ApiScope {
    pub const SELF_WRITE: &'static str = "self.write";
    pub const SELF_READ: &'static str = "self.read";
    pub const SESSION_REVOKE: &'static str = "self.session.revoke";
    pub const SESSION_READ: &'static str = "self.session.read";
    pub const PASSWORD_CHANGE: &'static str = "self.password.change";

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::SelfWrite => Self::SELF_WRITE,
            Self::SelfRead => Self::SELF_READ,
            Self::SessionRevoke => Self::SESSION_REVOKE,
            Self::SessionRead => Self::SESSION_READ,
            Self::PasswordChange => Self::PASSWORD_CHANGE,
        }
    }

    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            Self::SELF_WRITE => Self::SelfWrite,
            Self::SELF_READ => Self::SelfRead,
            Self::SESSION_REVOKE => Self::SessionRevoke,
            Self::SESSION_READ => Self::SessionRead,
            Self::PASSWORD_CHANGE => Self::PasswordChange,
            _ => return None,
        })
    }
}

/// First segment owned by the self-service scopes. A pattern below it is an API
/// pattern even when the current catalog has no matching leaf yet; expansion
/// still happens only against known names.
const API_SCOPE_NAMESPACE: &str = "self";

/// Selects every scope of the target resource.
const ANY_SCOPE: &str = "*";

fn is_protocol_scope(name: &str) -> bool {
    matches!(
        name,
        StandardScopes::OPENID
            | StandardScopes::PROFILE
            | StandardScopes::EMAIL
            | StandardScopes::ADDRESS
            | StandardScopes::PHONE
            | StandardScopes::OFFLINE_ACCESS
    )
}

/// Returns the prefix of a syntactically valid trailing `.*` pattern.
///
/// A pattern is valid only when the star is the final character, follows a dot,
/// and every prefix segment is non-empty. Asterisks anywhere else are not a
/// wildcard.
fn scope_pattern_prefix(pattern: &str) -> Option<&str> {
    let prefix = pattern.strip_suffix(".*")?;
    if prefix.is_empty()
        || prefix.contains('*')
        || prefix.split('.').any(|segment| segment.is_empty())
    {
        return None;
    }
    Some(prefix)
}

/// Whether `name` is `*` or a syntactically valid trailing-`.*` scope pattern.
#[must_use]
pub fn is_scope_pattern(name: &str) -> bool {
    name == ANY_SCOPE || scope_pattern_prefix(name).is_some()
}

/// General dot-hierarchy matching between a granted name and a requested name.
///
/// - An exact granted name matches only the same exact requested name.
/// - A trailing `.*` matches every descendant at a segment boundary, but not
///   the bare prefix itself.
/// - `*` matches every resource scope. Protocol scopes such as `offline_access`
///   belong to no resource and are always requested by name.
/// - A broader requested pattern can be covered by a still broader granted
///   pattern; an exact granted leaf can never cover an open requested pattern.
#[must_use]
pub fn scope_pattern_matches(granted: &str, requested: &str) -> bool {
    let granted_pattern = is_scope_pattern(granted);
    let requested_pattern = is_scope_pattern(requested);

    // A token containing an asterisk is either a valid trailing pattern or not
    // a usable scope name at all. It must never match as an exact literal.
    if (granted.contains('*') && !granted_pattern)
        || (requested.contains('*') && !requested_pattern)
    {
        return false;
    }

    if requested_pattern {
        return granted_pattern && pattern_covers_pattern(granted, requested);
    }
    if granted_pattern {
        return pattern_matches_name(granted, requested);
    }
    granted == requested
}

fn pattern_matches_name(pattern: &str, name: &str) -> bool {
    if pattern == ANY_SCOPE {
        return !is_protocol_scope(name);
    }
    let Some(prefix) = scope_pattern_prefix(pattern) else {
        return false;
    };
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some(descendant) = rest.strip_prefix('.') else {
        return false;
    };
    !descendant.is_empty() && descendant.split('.').all(|segment| !segment.is_empty())
}

fn pattern_covers_pattern(granted: &str, requested: &str) -> bool {
    if granted == ANY_SCOPE {
        return true;
    }
    let (Some(granted_prefix), Some(requested_prefix)) = (
        scope_pattern_prefix(granted),
        scope_pattern_prefix(requested),
    ) else {
        return false;
    };
    if granted_prefix == requested_prefix {
        return true;
    }
    requested_prefix
        .strip_prefix(granted_prefix)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|descendant| {
            !descendant.is_empty() && descendant.split('.').all(|segment| !segment.is_empty())
        })
}

fn is_api_scope_pattern(pattern: &str) -> bool {
    pattern == ANY_SCOPE
        || scope_pattern_prefix(pattern)
            .and_then(|prefix| prefix.split('.').next())
            .is_some_and(|namespace| namespace == API_SCOPE_NAMESPACE)
}

fn is_management_scope_pattern(pattern: &str) -> bool {
    ManagementScope::ALL
        .iter()
        .any(|scope| scope_pattern_matches(pattern, scope.name()))
}

/// Whether a scope requested for `resources` names scopes of other APIs only.
/// Without a target, names refer to the built-in GraphQL resource.
fn targets_other_apis(resources: &[String]) -> bool {
    !resources.is_empty() && !resources.iter().any(|uri| uri == API_RESOURCE)
}

/// A parsed scope string.
///
/// A scope code is unique only within its resource, so what `user.read` means
/// depends on the target. Use [`ScopeSet::parse_for_resources`] whenever the
/// target is known: at any resource other than [`API_RESOURCE`] every
/// non-protocol name is that resource's own permission and never a management or
/// self-service scope of this service.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopeSet {
    pub openid: bool,
    pub profile: bool,
    pub email: bool,
    pub address: bool,
    pub phone: bool,
    pub offline_access: bool,
    /// The set targets other APIs, so built-in names have no special meaning.
    other_apis: bool,
    api: BTreeSet<ApiScope>,
    /// Trusted instance-management scopes. These are deliberately kept out of
    /// `custom`: a custom scope never becomes a management grant and role
    /// names are never parsed as scopes.
    management: BTreeSet<ManagementScope>,
    /// Raw wildcard patterns, preserved exactly as requested.
    patterns: BTreeSet<String>,
    custom: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeParseError {
    scope_name: String,
}

impl ScopeParseError {
    pub fn scope_name(&self) -> &str {
        &self.scope_name
    }
}

impl fmt::Display for ScopeParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid scope token: {}", self.scope_name)
    }
}

impl Error for ScopeParseError {}

impl ScopeSet {
    /// Parse a scope string whose names refer to the built-in GraphQL resource.
    pub fn parse(scope_str: &str) -> Result<Self, ScopeParseError> {
        Self::parse_names(scope_str, false)
    }

    /// Parse a scope string requested or granted for `resources`.
    pub fn parse_for_resources(
        scope_str: &str,
        resources: &[String],
    ) -> Result<Self, ScopeParseError> {
        Self::parse_names(scope_str, targets_other_apis(resources))
    }

    fn parse_names(scope_str: &str, other_apis: bool) -> Result<Self, ScopeParseError> {
        let mut set = Self {
            other_apis,
            ..Self::default()
        };

        for scope in scope_str.split(' ').filter(|scope| !scope.is_empty()) {
            // RFC 6749 scope-token: printable ASCII except quote and backslash.
            if !scope
                .bytes()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            {
                return Err(ScopeParseError {
                    scope_name: scope.to_owned(),
                });
            }
            match scope {
                StandardScopes::OPENID => set.openid = true,
                StandardScopes::PROFILE => set.profile = true,
                StandardScopes::EMAIL => set.email = true,
                StandardScopes::ADDRESS => set.address = true,
                StandardScopes::PHONE => set.phone = true,
                StandardScopes::OFFLINE_ACCESS => set.offline_access = true,
                // Any asterisk must be `*` alone or a valid trailing `.*`
                // pattern. Embedded stars, repeated stars, empty segments and
                // other malformed wildcard shapes are rejected instead of
                // being treated as custom names.
                other if other.contains('*') => {
                    if !is_scope_pattern(other) {
                        return Err(ScopeParseError {
                            scope_name: other.to_owned(),
                        });
                    }
                    set.patterns.insert(other.to_owned());
                }
                other if !other_apis && ApiScope::parse(other).is_some() => {
                    set.api
                        .insert(ApiScope::parse(other).expect("scope was checked"));
                }
                // Exact trusted-catalog lookup only.
                other if !other_apis && ManagementScope::from_name(other).is_some() => {
                    set.management
                        .insert(ManagementScope::from_name(other).expect("scope was checked"));
                }
                other => {
                    set.custom.insert(other.to_owned());
                }
            }
        }

        Ok(set)
    }

    pub fn to_scope_string(&self) -> String {
        let mut scopes = Vec::new();
        if self.openid {
            scopes.push(StandardScopes::OPENID);
        }
        if self.profile {
            scopes.push(StandardScopes::PROFILE);
        }
        if self.email {
            scopes.push(StandardScopes::EMAIL);
        }
        if self.address {
            scopes.push(StandardScopes::ADDRESS);
        }
        if self.phone {
            scopes.push(StandardScopes::PHONE);
        }
        if self.offline_access {
            scopes.push(StandardScopes::OFFLINE_ACCESS);
        }
        for scope in &self.api {
            scopes.push(scope.name());
        }
        for scope in &self.management {
            scopes.push(scope.name());
        }
        scopes.extend(self.patterns.iter().map(String::as_str));
        scopes.extend(self.custom.iter().map(String::as_str));
        scopes.join(" ")
    }

    pub fn names(&self) -> Vec<&str> {
        let mut scopes = Vec::new();
        if self.openid {
            scopes.push(StandardScopes::OPENID);
        }
        if self.profile {
            scopes.push(StandardScopes::PROFILE);
        }
        if self.email {
            scopes.push(StandardScopes::EMAIL);
        }
        if self.address {
            scopes.push(StandardScopes::ADDRESS);
        }
        if self.phone {
            scopes.push(StandardScopes::PHONE);
        }
        if self.offline_access {
            scopes.push(StandardScopes::OFFLINE_ACCESS);
        }
        for scope in &self.api {
            scopes.push(scope.name());
        }
        for scope in &self.management {
            scopes.push(scope.name());
        }
        scopes.extend(self.patterns.iter().map(String::as_str));
        scopes.extend(self.custom.iter().map(String::as_str));
        scopes
    }

    /// Whether this set grants `name`, using literal names and general
    /// dot-hierarchy wildcard matching.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        match name {
            StandardScopes::OPENID => return self.openid,
            StandardScopes::PROFILE => return self.profile,
            StandardScopes::EMAIL => return self.email,
            StandardScopes::ADDRESS => return self.address,
            StandardScopes::PHONE => return self.phone,
            StandardScopes::OFFLINE_ACCESS => return self.offline_access,
            _ => {}
        }

        self.api.iter().any(|scope| scope.name() == name)
            || self.management.iter().any(|scope| scope.name() == name)
            || self.custom.contains(name)
            || self
                .patterns
                .iter()
                .any(|pattern| scope_pattern_matches(pattern, name))
    }

    #[must_use]
    pub fn has_patterns(&self) -> bool {
        !self.patterns.is_empty()
    }

    #[must_use]
    pub fn patterns(&self) -> Vec<&str> {
        self.patterns.iter().map(String::as_str).collect()
    }

    pub fn contains_openid(&self) -> bool {
        self.openid
    }

    pub fn contains_offline_access(&self) -> bool {
        self.offline_access
    }

    /// Trusted management scopes carried or implied by this set. Patterns are
    /// expanded only against `ManagementScope::ALL`. A set for other APIs carries
    /// none, whatever its names.
    #[must_use]
    pub fn management_scopes(&self) -> Vec<ManagementScope> {
        ManagementScope::ALL
            .into_iter()
            .filter(|scope| self.has_management_scope(*scope))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    #[must_use]
    pub fn has_management_scopes(&self) -> bool {
        ManagementScope::ALL
            .into_iter()
            .any(|scope| self.has_management_scope(scope))
    }

    #[must_use]
    pub fn has_management_scope(&self, scope: ManagementScope) -> bool {
        !self.other_apis
            && (self.management.contains(&scope)
                || self
                    .patterns
                    .iter()
                    .any(|pattern| scope_pattern_matches(pattern, scope.name())))
    }

    /// Replaces the management subset without touching other scope categories.
    /// Existing management patterns are removed; unrelated patterns remain.
    pub fn replace_management_scopes(&mut self, scopes: impl IntoIterator<Item = ManagementScope>) {
        if self.other_apis {
            return;
        }
        self.management = scopes.into_iter().collect();
        self.patterns
            .retain(|pattern| !is_management_scope_pattern(pattern));
    }

    /// Protocol controls are grant context, not resource-server permissions.
    pub fn has_resource_permissions(&self) -> bool {
        self.has_api_scopes() || self.has_management_scopes() || self.has_custom_scopes()
    }

    /// Restrict resource permissions while retaining the grant's protocol controls.
    /// `All` is required for a single access token usable at every target.
    ///
    /// Only exact leaf candidates are intersected. Wildcard patterns from this
    /// grant or from resource ceilings are not turned into grants here; the
    /// provider expands actual requests against the known catalog before
    /// issuance.
    pub fn for_resources(&self, resources: &[Self], coverage: ResourceScopeCoverage) -> Self {
        let mut candidates = self.names();
        for resource in resources {
            candidates.extend(resource.names());
        }
        let permissions = candidates
            .into_iter()
            .filter(|name| !is_scope_pattern(name))
            .filter(|name| {
                let candidate =
                    Self::parse_names(name, self.other_apis).expect("domain scope name");
                candidate.has_resource_permissions()
                    && self.covers(&candidate)
                    && match coverage {
                        ResourceScopeCoverage::Any => {
                            resources.iter().any(|set| set.covers(&candidate))
                        }
                        ResourceScopeCoverage::All => {
                            resources.iter().all(|set| set.covers(&candidate))
                        }
                    }
            })
            .collect::<Vec<_>>();
        let mut result =
            Self::parse_names(&permissions.join(" "), self.other_apis).expect("domain scope names");
        result.openid = self.openid;
        result.profile = self.profile;
        result.email = self.email;
        result.address = self.address;
        result.phone = self.phone;
        result.offline_access = self.offline_access;
        result
    }

    #[must_use]
    pub fn covers(&self, requested: &Self) -> bool {
        requested.names().into_iter().all(|name| self.matches(name))
    }

    #[must_use]
    pub fn allows(&self, required: ApiScope) -> bool {
        !self.other_apis && self.matches(required.name())
    }

    #[must_use]
    pub fn has_api_scopes(&self) -> bool {
        !self.other_apis
            && (!self.api.is_empty()
                || self
                    .patterns
                    .iter()
                    .any(|pattern| is_api_scope_pattern(pattern)))
    }

    pub fn has_custom_scopes(&self) -> bool {
        !self.custom.is_empty()
            || self.patterns.iter().any(|pattern| {
                self.other_apis
                    || (!is_api_scope_pattern(pattern) && !is_management_scope_pattern(pattern))
            })
    }

    /// Exact permission names that belong to other APIs.
    pub fn custom_scopes(&self) -> impl Iterator<Item = &str> {
        self.custom.iter().map(String::as_str)
    }
}

impl FromStr for ScopeSet {
    type Err = ScopeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::authorization::catalog::ManagementScope;

    use super::{
        API_RESOURCE, ApiScope, ResourceScopeCoverage, ScopeSet, is_scope_pattern,
        scope_pattern_matches,
    };

    #[test]
    fn resource_coverage_preserves_controls_and_intersects_exact_leaves() {
        let granted =
            ScopeSet::parse("openid profile email address phone offline_access self.*").unwrap();
        let resources = [
            ScopeSet::parse("self.* email").unwrap(),
            ScopeSet::parse("self.read").unwrap(),
        ];
        assert_eq!(
            granted
                .for_resources(&resources, ResourceScopeCoverage::All)
                .to_scope_string(),
            "openid profile email address phone offline_access self.read"
        );
        assert_eq!(
            granted
                .for_resources(&resources, ResourceScopeCoverage::Any)
                .to_scope_string(),
            "openid profile email address phone offline_access self.read"
        );
        let controls =
            ScopeSet::parse("openid profile email address phone offline_access").unwrap();
        assert!(!controls.has_resource_permissions());
        assert_eq!(
            granted.for_resources(&[ScopeSet::default()], ResourceScopeCoverage::All),
            controls
        );
    }

    #[test]
    fn resource_intersection_does_not_manufacture_wildcards() {
        let granted = ScopeSet::parse("openid self.* orders.*").unwrap();
        assert_eq!(
            granted
                .for_resources(
                    &[ScopeSet::parse("self.read orders.read").unwrap()],
                    ResourceScopeCoverage::All,
                )
                .to_scope_string(),
            "openid self.read orders.read"
        );
        // A pattern-only ceiling yields no manufactured wildcard grant.
        assert_eq!(
            granted
                .for_resources(
                    &[ScopeSet::parse("self.* orders.*").unwrap()],
                    ResourceScopeCoverage::All,
                )
                .to_scope_string(),
            "openid"
        );
        // Exact leaves may still intersect a pattern ceiling.
        let exact = ScopeSet::parse("openid self.read orders.read").unwrap();
        assert_eq!(
            exact
                .for_resources(
                    &[ScopeSet::parse("self.* orders.*").unwrap()],
                    ResourceScopeCoverage::All,
                )
                .to_scope_string(),
            "openid self.read orders.read"
        );
    }

    #[test]
    fn parse_valid_scope_string() {
        let scope = ScopeSet::parse("openid profile email").unwrap();
        assert!(scope.openid);
        assert!(scope.profile);
        assert!(scope.email);
        assert!(!scope.offline_access);
    }

    #[test]
    fn custom_scopes_round_trip_and_use_exact_matching() {
        let scope = ScopeSet::parse("openid orders.read orders.read orders").unwrap();
        assert_eq!(scope.to_scope_string(), "openid orders orders.read");
        assert!(scope.covers(&ScopeSet::parse("orders.read").unwrap()));
        assert!(
            !ScopeSet::parse("orders")
                .unwrap()
                .covers(&ScopeSet::parse("orders.read").unwrap())
        );
        let selected = scope.for_resources(
            &[ScopeSet::parse("orders.read").unwrap()],
            ResourceScopeCoverage::All,
        );
        assert_eq!(selected.to_scope_string(), "openid orders.read");
        for invalid in ["orders\tread", "orders\\read", "orders\"read", "订单"] {
            assert!(ScopeSet::parse(invalid).is_err());
        }
    }

    #[test]
    fn parse_empty_scope_string() {
        let scope = ScopeSet::parse("").unwrap();
        assert!(!scope.openid);
        assert!(!scope.profile);
        assert!(!scope.email);
        assert!(!scope.offline_access);
    }

    #[test]
    fn to_scope_string_includes_address_and_phone_in_standard_order() {
        let scope = ScopeSet {
            openid: true,
            profile: false,
            email: false,
            address: true,
            phone: true,
            offline_access: true,
            api: BTreeSet::new(),
            management: BTreeSet::new(),
            patterns: BTreeSet::new(),
            custom: BTreeSet::new(),
            other_apis: false,
        };

        assert_eq!(
            scope.to_scope_string(),
            "openid address phone offline_access"
        );
    }

    #[test]
    fn names_returns_requested_scope_names_in_standard_order() {
        let scope = ScopeSet::parse("phone openid address").unwrap();

        assert_eq!(scope.names(), vec!["openid", "address", "phone"]);
    }

    #[test]
    fn wildcard_matching_supports_any_prefix_depth() {
        let broad = ScopeSet::parse("catalog.*").unwrap();
        assert!(broad.matches("catalog.products.read"));
        assert!(broad.matches("catalog.products.variants.read"));
        assert!(!broad.matches("catalog"));
        assert!(broad.covers(&ScopeSet::parse("catalog.products.*").unwrap()));
        assert!(scope_pattern_matches("catalog.*", "catalog.products.*"));
        assert!(!scope_pattern_matches("catalog.products.*", "catalog.*"));

        let narrow = ScopeSet::parse("catalog.products.*").unwrap();
        assert!(narrow.matches("catalog.products.read"));
        assert!(narrow.matches("catalog.products.variants.read"));
        assert!(!narrow.matches("catalog.orders.read"));
    }

    #[test]
    fn literal_leaves_do_not_inherit_or_cover_open_patterns() {
        let scope = ScopeSet::parse("self.write self.session.revoke").unwrap();
        assert!(scope.allows(ApiScope::SelfWrite));
        assert!(!scope.allows(ApiScope::SelfRead));
        assert!(scope.allows(ApiScope::SessionRevoke));
        assert!(!scope.allows(ApiScope::SessionRead));

        let exact = ScopeSet::parse("self.read").unwrap();
        assert!(exact.matches("self.read"));
        assert!(!exact.matches("user"));
        assert!(!exact.matches("self.write"));
        assert!(!exact.covers(&ScopeSet::parse("self.*").unwrap()));
    }

    #[test]
    fn covers_subset_and_hierarchical_wildcard_scopes() {
        let granted = ScopeSet::parse("openid profile self.*").unwrap();

        assert!(granted.covers(&ScopeSet::parse("openid").unwrap()));
        assert!(granted.covers(&ScopeSet::parse("openid self.read").unwrap()));
        assert!(granted.covers(&ScopeSet::parse("openid self.write").unwrap()));
        assert!(!granted.covers(&ScopeSet::parse("openid user").unwrap()));
        assert!(!granted.covers(&ScopeSet::parse("openid email").unwrap()));
    }

    #[test]
    fn management_scopes_are_exact_and_separate_from_custom_scopes() {
        let scope = ScopeSet::parse("openid user.read session.read").unwrap();
        assert!(scope.has_management_scopes());
        assert_eq!(
            scope.management_scopes(),
            vec![ManagementScope::UsersRead, ManagementScope::SessionsRead]
        );
        assert!(scope.has_management_scope(ManagementScope::UsersRead));
        assert!(!scope.has_management_scope(ManagementScope::UsersWrite));
        assert!(!scope.has_custom_scopes());
        assert!(scope.has_resource_permissions());
        assert_eq!(scope.to_scope_string(), "openid user.read session.read");
    }

    #[test]
    fn custom_patterns_are_preserved_separately_from_custom_leaves() {
        let scope = ScopeSet::parse("orders.* orders.read").unwrap();
        assert!(scope.has_patterns());
        assert_eq!(scope.patterns(), vec!["orders.*"]);
        assert!(scope.has_custom_scopes());
        assert!(scope.matches("orders.read"));
        assert!(scope.matches("orders.items.read"));
        assert!(!scope.matches("orders"));
        assert!(scope.covers(&ScopeSet::parse("orders.items.*").unwrap()));
        assert_eq!(scope.names(), vec!["orders.*", "orders.read"]);
        assert_eq!(scope.to_scope_string(), "orders.* orders.read");
    }

    #[test]
    fn matches_recognizes_standard_and_custom_names() {
        let scope = ScopeSet::parse("openid profile orders.read").unwrap();
        assert!(scope.matches("openid"));
        assert!(scope.matches("profile"));
        assert!(!scope.matches("email"));
        assert!(scope.matches("orders.read"));
        assert!(!scope.matches("orders"));
    }

    #[test]
    fn wildcard_patterns_match_descendants_at_segment_boundaries() {
        let scope = ScopeSet::parse("self.session.* user.* orders.items.*").unwrap();

        assert!(scope.has_patterns());
        assert_eq!(
            scope.patterns(),
            vec!["orders.items.*", "self.session.*", "user.*"]
        );
        assert!(scope.matches("user.read"));
        assert!(scope.matches("user.write.deep"));
        assert!(!scope.matches("user"));
        assert!(!scope.matches("user."));
        assert!(!scope.matches("userish.read"));
        assert!(!scope.matches("users.read"));
        assert!(scope.matches("self.session.revoke"));
        assert!(!scope.matches("self.read"));
        assert!(scope.matches("orders.items.create"));
        assert!(!scope.matches("orders.item.create"));
        assert!(!scope.matches("orders.items"));
    }

    #[test]
    fn api_wildcards_allow_their_descendant_scopes() {
        for selector in ["self.*", "*"] {
            let scope = ScopeSet::parse(selector).unwrap();
            assert!(scope.has_api_scopes(), "{selector}");
            assert!(scope.allows(ApiScope::SelfRead), "{selector}");
            assert!(scope.allows(ApiScope::SelfWrite), "{selector}");
            assert!(scope.allows(ApiScope::SessionRead), "{selector}");
            assert!(scope.allows(ApiScope::SessionRevoke), "{selector}");
            assert!(scope.allows(ApiScope::PasswordChange), "{selector}");
        }
        assert!(!ScopeSet::parse("self.*").unwrap().has_management_scopes());
        assert!(!ScopeSet::parse("user.*").unwrap().has_api_scopes());
    }

    #[test]
    fn any_scope_covers_resource_scopes_but_no_protocol_scope() {
        let any = ScopeSet::parse("*").unwrap();
        assert_eq!(any.management_scopes().len(), ManagementScope::ALL.len());
        assert!(any.covers(&ScopeSet::parse("user.read self.read orders.read").unwrap()));
        assert!(any.covers(&ScopeSet::parse("user.* *").unwrap()));
        assert!(!ScopeSet::parse("user.*").unwrap().covers(&any));
        for protocol in [
            "openid",
            "profile",
            "email",
            "address",
            "phone",
            "offline_access",
        ] {
            assert!(!any.matches(protocol), "{protocol}");
            assert!(!scope_pattern_matches("*", protocol), "{protocol}");
        }
    }

    #[test]
    fn names_for_another_resource_never_become_built_in_scopes() {
        let resources = ["https://orders.example/api".to_owned()];
        for requested in ["user.read self.read orders.read", "*", "user.*"] {
            let scope = ScopeSet::parse_for_resources(requested, &resources).unwrap();
            assert!(!scope.has_management_scopes(), "{requested}");
            assert!(scope.management_scopes().is_empty(), "{requested}");
            assert!(!scope.has_management_scope(ManagementScope::UsersRead));
            assert!(!scope.has_api_scopes(), "{requested}");
            assert!(!scope.allows(ApiScope::SelfRead), "{requested}");
            assert!(scope.has_custom_scopes(), "{requested}");
            assert!(scope.has_resource_permissions(), "{requested}");
        }

        let scope = ScopeSet::parse_for_resources("openid user.read", &resources).unwrap();
        assert!(scope.openid);
        assert_eq!(scope.custom_scopes().collect::<Vec<_>>(), vec!["user.read"]);
        let selected = scope.for_resources(
            &[ScopeSet::parse_for_resources("user.read orders.read", &resources).unwrap()],
            ResourceScopeCoverage::All,
        );
        assert_eq!(selected.to_scope_string(), "openid user.read");
        assert!(!selected.has_management_scopes());

        // The built-in resource keeps their meaning, alone or among others.
        for resources in [
            vec![],
            vec![API_RESOURCE.to_owned()],
            vec![resources[0].clone(), API_RESOURCE.to_owned()],
        ] {
            let scope = ScopeSet::parse_for_resources("user.read", &resources).unwrap();
            assert!(scope.has_management_scope(ManagementScope::UsersRead));
        }
    }

    #[test]
    fn management_replacement_preserves_other_patterns() {
        let scope = ScopeSet::parse("openid user.* session.read orders.*").unwrap();
        assert_eq!(
            scope.management_scopes(),
            vec![
                ManagementScope::UsersRead,
                ManagementScope::UsersWrite,
                ManagementScope::SessionsRead
            ]
        );

        let mut without = scope.clone();
        without.replace_management_scopes([]);
        assert!(!without.has_management_scopes());
        assert_eq!(without.patterns(), vec!["orders.*"]);
        assert!(without.contains_openid());

        let mut replaced = scope;
        replaced.replace_management_scopes([ManagementScope::UsersRead]);
        assert_eq!(
            replaced.management_scopes(),
            vec![ManagementScope::UsersRead]
        );
        assert_eq!(replaced.patterns(), vec!["orders.*"]);
    }

    #[test]
    fn names_outside_the_catalog_are_ordinary_custom_scopes() {
        for name in ["users.read", "user.read.extra", "management.user.read"] {
            let scope = ScopeSet::parse(name).unwrap();
            assert!(scope.has_custom_scopes(), "{name}");
            assert!(!scope.has_management_scopes(), "{name}");
            assert!(!scope.has_api_scopes(), "{name}");
        }
    }

    #[test]
    fn covers_management_scopes_exactly_and_through_patterns() {
        let granted = ScopeSet::parse("openid user.read").unwrap();
        assert!(granted.covers(&ScopeSet::parse("user.read").unwrap()));
        assert!(!granted.covers(&ScopeSet::parse("user.write").unwrap()));
        assert!(!granted.covers(&ScopeSet::parse("user.*").unwrap()));

        let wildcard = ScopeSet::parse("user.*").unwrap();
        assert!(wildcard.covers(&ScopeSet::parse("user.read user.write").unwrap()));
        assert!(!wildcard.covers(&ScopeSet::parse("client.read").unwrap()));
    }

    #[test]
    fn malformed_wildcards_are_rejected() {
        for invalid in [
            "**",
            "*.read",
            "*.*",
            "user*",
            "user.**",
            "user.*.*",
            "user.*.read",
            "user..*",
            ".*",
            "..*",
        ] {
            assert!(!is_scope_pattern(invalid), "{invalid}");
            assert!(ScopeSet::parse(invalid).is_err(), "{invalid}");
        }
        for valid in ["*", "user.*", "a.b.c.*", "self.session.*"] {
            assert!(is_scope_pattern(valid), "{valid}");
            assert!(ScopeSet::parse(valid).is_ok(), "{valid}");
        }
        assert!(!is_scope_pattern("user"));
        assert!(!is_scope_pattern("user.read"));
    }
}
