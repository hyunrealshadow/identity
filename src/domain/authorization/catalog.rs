//! Trusted management authorization catalog.
//!
//! This module is the single source of truth for the built-in management
//! scopes. It is deliberately compiled into the service and never derived from
//! database rows, user metadata, translations or console labels.
//!
//! Lookups are exact-match only, and ownership of one scope never grants another
//! scope. The names belong to the built-in GraphQL resource: the same code at
//! another resource is an unrelated permission, so a caller that classifies a
//! name must already know which resource it is for.

use std::{collections::HashSet, fmt};

pub const MANAGEMENT_SCOPE_COUNT: usize = <ManagementScope as strum::EnumCount>::COUNT;

/// Required human authentication. Machine principals never claim either human
/// level, and M2M flows are limited separately by [`ManagementFlowAllowance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HumanAuthenticationRequirement {
    None,
    Aal2,
    RecentAal2,
}

impl HumanAuthenticationRequirement {
    #[must_use]
    pub const fn requires_aal2(self) -> bool {
        matches!(self, Self::Aal2 | Self::RecentAal2)
    }

    #[must_use]
    pub const fn requires_recent_aal2(self) -> bool {
        matches!(self, Self::RecentAal2)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Aal2 => "aal2",
            Self::RecentAal2 => "recent_aal2",
        }
    }
}

impl fmt::Display for HumanAuthenticationRequirement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Supported principal/flow combinations for a management scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManagementFlowAllowance {
    pub user_authorization_code: bool,
    pub confidential_client_credentials: bool,
}

impl ManagementFlowAllowance {
    pub const USER_ONLY: Self = Self {
        user_authorization_code: true,
        confidential_client_credentials: false,
    };

    pub const USER_AND_CLIENT_CREDENTIALS: Self = Self {
        user_authorization_code: true,
        confidential_client_credentials: true,
    };
}

/// One trusted catalog entry. `reserved` is always true for the built-in set;
/// the field is explicit so seeds and migrations cannot accidentally treat a
/// management scope as an editable custom scope.
#[derive(Debug, Clone, Copy)]
pub struct ManagementScopeDefinition {
    pub scope: ManagementScope,
    pub name: &'static str,
    pub action: &'static str,
    pub description: &'static str,
    pub human_authentication: HumanAuthenticationRequirement,
    pub flows: ManagementFlowAllowance,
    pub reserved: bool,
}

impl ManagementScopeDefinition {
    #[must_use]
    pub const fn m2m_allowed(&self) -> bool {
        self.flows.confidential_client_credentials
    }
}

/// The trusted management scopes.
///
/// Adding a variant requires a catalog entry, migration seed, error/translation
/// review, a decision on built-in preset membership and an explicit M2M review.
/// There is no future-scope wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, strum::EnumCount)]
pub enum ManagementScope {
    UsersRead,
    UsersWrite,
    SessionsRead,
    ClientsRead,
    ClientsWrite,
    ClientsDelete,
    ClientCredentialsRead,
    ClientCredentialsWrite,
    ClientCredentialsRevoke,
    ResourcesRead,
    ResourcesWrite,
    ScopesRead,
    ScopesWrite,
    SettingsRead,
    ProtocolSettingsWrite,
    AuthenticationSettingsWrite,
    SessionSettingsWrite,
    EmailSettingsRead,
    EmailSettingsWrite,
    EmailTemplatesWrite,
    KeysRead,
    KeysWrite,
    KeysRevoke,
    AuditRead,
    PseudonymsConvert,
    RolesRead,
    RolesWrite,
    RoleAssignmentsRead,
    RoleAssignmentsWrite,
    GroupsRead,
    GroupsWrite,
    GroupsDelete,
    GroupMembersRead,
    GroupMembersWrite,
    PermissionDelegate,
}

impl ManagementScope {
    pub const ALL: [Self; MANAGEMENT_SCOPE_COUNT] = [
        Self::UsersRead,
        Self::UsersWrite,
        Self::SessionsRead,
        Self::ClientsRead,
        Self::ClientsWrite,
        Self::ClientsDelete,
        Self::ClientCredentialsRead,
        Self::ClientCredentialsWrite,
        Self::ClientCredentialsRevoke,
        Self::ResourcesRead,
        Self::ResourcesWrite,
        Self::ScopesRead,
        Self::ScopesWrite,
        Self::SettingsRead,
        Self::ProtocolSettingsWrite,
        Self::AuthenticationSettingsWrite,
        Self::SessionSettingsWrite,
        Self::EmailSettingsRead,
        Self::EmailSettingsWrite,
        Self::EmailTemplatesWrite,
        Self::KeysRead,
        Self::KeysWrite,
        Self::KeysRevoke,
        Self::AuditRead,
        Self::PseudonymsConvert,
        Self::RolesRead,
        Self::RolesWrite,
        Self::RoleAssignmentsRead,
        Self::RoleAssignmentsWrite,
        Self::GroupsRead,
        Self::GroupsWrite,
        Self::GroupsDelete,
        Self::GroupMembersRead,
        Self::GroupMembersWrite,
        Self::PermissionDelegate,
    ];

    #[must_use]
    pub fn definition(self) -> &'static ManagementScopeDefinition {
        MANAGEMENT_SCOPES
            .iter()
            .find(|definition| definition.scope == self)
            .expect("trusted catalog covers every ManagementScope variant")
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        self.definition().name
    }

    #[must_use]
    pub fn action(self) -> &'static str {
        self.definition().action
    }

    #[must_use]
    pub fn description(self) -> &'static str {
        self.definition().description
    }

    #[must_use]
    pub fn human_authentication(self) -> HumanAuthenticationRequirement {
        self.definition().human_authentication
    }

    #[must_use]
    pub fn m2m_allowed(self) -> bool {
        self.definition().m2m_allowed()
    }

    /// Exact catalog lookup. `users.read` and `user.read.extra` are both
    /// unknown.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        MANAGEMENT_SCOPES
            .iter()
            .find(|definition| definition.name == name)
            .map(|definition| definition.scope)
    }

    /// Exact catalog lookup with a diagnostic error for unknown names.
    pub fn parse(name: &str) -> Result<Self, ManagementScopeError> {
        Self::from_name(name).ok_or(ManagementScopeError::Unknown)
    }

    /// Whether this scope can change an owner's security boundary. These
    /// actions additionally require a recent-AAL2 human owner actor.
    #[must_use]
    pub const fn is_owner_target_sensitive(self) -> bool {
        matches!(self, Self::UsersWrite)
    }

    /// Scopes that first-party machine clients must never receive.
    #[must_use]
    pub fn is_human_only(self) -> bool {
        HUMAN_ONLY_SCOPES.contains(&self)
    }
}

impl fmt::Display for ManagementScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ManagementScopeError {
    #[error("unknown management scope")]
    Unknown,
}

#[must_use]
pub fn is_management_scope_name(name: &str) -> bool {
    ManagementScope::from_name(name).is_some()
}

const fn entry(
    scope: ManagementScope,
    name: &'static str,
    action: &'static str,
    description: &'static str,
    human_authentication: HumanAuthenticationRequirement,
    flows: ManagementFlowAllowance,
) -> ManagementScopeDefinition {
    ManagementScopeDefinition {
        scope,
        name,
        action,
        description,
        human_authentication,
        flows,
        reserved: true,
    }
}

/// Explicit catalog.
pub const MANAGEMENT_SCOPES: [ManagementScopeDefinition; MANAGEMENT_SCOPE_COUNT] = [
    entry(
        ManagementScope::UsersRead,
        "user.read",
        "user.read",
        "Read users and user management details",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::UsersWrite,
        "user.write",
        "user.write",
        "Create, update, enable, disable, or unlock users",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::SessionsRead,
        "session.read",
        "session.read",
        "Read sessions across users",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ClientsRead,
        "client.read",
        "client.read",
        "Read OAuth client configuration",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ClientsWrite,
        "client.write",
        "client.write",
        "Create, update, enable, disable, or assign scopes to OAuth clients",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ClientsDelete,
        "client.delete",
        "client.delete",
        "Delete OAuth clients",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::ClientCredentialsRead,
        "client_credential.read",
        "client_credential.read",
        "Read client credential metadata",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ClientCredentialsWrite,
        "client_credential.write",
        "client_credential.write",
        "Create or rotate client credentials",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::ClientCredentialsRevoke,
        "client_credential.revoke",
        "client_credential.revoke",
        "Revoke client credentials",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::ResourcesRead,
        "resource.read",
        "resource.read",
        "Read API resources",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ResourcesWrite,
        "resource.write",
        "resource.write",
        "Create, update, enable, or disable API resources",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ScopesRead,
        "scope.read",
        "scope.read",
        "Read the scope catalog",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ScopesWrite,
        "scope.write",
        "scope.write",
        "Create or update non-reserved scopes",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::SettingsRead,
        "setting.read",
        "setting.read",
        "Read general, protocol, authentication and session settings",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::ProtocolSettingsWrite,
        "setting.protocol.write",
        "setting.protocol.write",
        "Update protocol settings",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::AuthenticationSettingsWrite,
        "setting.authentication.write",
        "setting.authentication.write",
        "Update password and sign-in settings",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::SessionSettingsWrite,
        "setting.session.write",
        "setting.session.write",
        "Update session settings",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::EmailSettingsRead,
        "setting.email.read",
        "setting.email.read",
        "Read email settings and templates",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::EmailSettingsWrite,
        "setting.email.write",
        "setting.email.write",
        "Update email delivery and policy and send test email",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::EmailTemplatesWrite,
        "setting.email_template.write",
        "setting.email_template.write",
        "Update email templates and send test email from a draft",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::KeysRead,
        "key.read",
        "key.read",
        "Read signing and data encryption key metadata",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::KeysWrite,
        "key.write",
        "key.write",
        "Add or rotate signing and data encryption keys",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::KeysRevoke,
        "key.revoke",
        "key.revoke",
        "Revoke signing and data encryption keys",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::AuditRead,
        "audit.read",
        "audit.read",
        "Read security audit events",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::PseudonymsConvert,
        "pseudonym.convert",
        "pseudonym.convert",
        "Convert between user or session IDs and their pseudonyms in logs",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::RolesRead,
        "role.read",
        "role.read",
        "Read business roles",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::RolesWrite,
        "role.write",
        "role.write",
        "Create or update business roles and their permissions",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::RoleAssignmentsRead,
        "role_assignment.read",
        "role_assignment.read",
        "Read user and group role assignments",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::RoleAssignmentsWrite,
        "role_assignment.write",
        "role_assignment.write",
        "Assign or revoke user and group roles",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::GroupsRead,
        "group.read",
        "group.read",
        "Read user groups",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::GroupsWrite,
        "group.write",
        "group.write",
        "Create, update, enable, or disable user groups",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::GroupsDelete,
        "group.delete",
        "group.delete",
        "Delete user groups",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::GroupMembersRead,
        "group_member.read",
        "group_member.read",
        "Read user group members",
        HumanAuthenticationRequirement::Aal2,
        ManagementFlowAllowance::USER_AND_CLIENT_CREDENTIALS,
    ),
    entry(
        ManagementScope::GroupMembersWrite,
        "group_member.write",
        "group_member.write",
        "Add or remove user group members",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
    entry(
        ManagementScope::PermissionDelegate,
        "permission.delegate",
        "permission.delegate",
        "Delegate a registered permission beyond the caller's current access",
        HumanAuthenticationRequirement::RecentAal2,
        ManagementFlowAllowance::USER_ONLY,
    ),
];

/// Scopes that must never be issued to machine clients in the first release.
pub const HUMAN_ONLY_SCOPES: [ManagementScope; 17] = [
    ManagementScope::ClientsDelete,
    ManagementScope::ClientCredentialsWrite,
    ManagementScope::ClientCredentialsRevoke,
    ManagementScope::ProtocolSettingsWrite,
    ManagementScope::AuthenticationSettingsWrite,
    ManagementScope::SessionSettingsWrite,
    ManagementScope::EmailSettingsWrite,
    ManagementScope::EmailTemplatesWrite,
    ManagementScope::KeysWrite,
    ManagementScope::KeysRevoke,
    ManagementScope::PseudonymsConvert,
    ManagementScope::RolesWrite,
    ManagementScope::RoleAssignmentsWrite,
    ManagementScope::GroupsWrite,
    ManagementScope::GroupsDelete,
    ManagementScope::GroupMembersWrite,
    ManagementScope::PermissionDelegate,
];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManagementCatalogError {
    #[error("management catalog contains duplicate scope {0}")]
    DuplicateScope(&'static str),
    #[error("management catalog contains duplicate name {0}")]
    DuplicateName(&'static str),
    #[error("management catalog entry is not marked reserved: {0}")]
    NotReserved(&'static str),
    #[error("human-only scope is exposed to machine clients: {0}")]
    HumanOnlyMachineScope(&'static str),
    #[error(
        "management catalog name is not a `resource.action` or `resource.section.action` name: {0}"
    )]
    InvalidShape(&'static str),
    #[error("management catalog is missing a definition for {0}")]
    MissingDefinition(&'static str),
}

/// Validate catalog coverage, M2M boundaries and
/// naming. Seeds/tests call this before writing catalog rows.
pub fn validate_catalog() -> Result<(), ManagementCatalogError> {
    let mut names = HashSet::new();
    let mut scopes = HashSet::new();

    for definition in &MANAGEMENT_SCOPES {
        if !scopes.insert(definition.scope) {
            return Err(ManagementCatalogError::DuplicateScope(definition.name));
        }
        if !names.insert(definition.name) {
            return Err(ManagementCatalogError::DuplicateName(definition.name));
        }
        if !definition.reserved {
            return Err(ManagementCatalogError::NotReserved(definition.name));
        }
        if !valid_management_name_shape(definition.name) {
            return Err(ManagementCatalogError::InvalidShape(definition.name));
        }
        if definition.m2m_allowed() && definition.scope.is_human_only() {
            return Err(ManagementCatalogError::HumanOnlyMachineScope(
                definition.name,
            ));
        }
    }

    for scope in ManagementScope::ALL {
        if !MANAGEMENT_SCOPES
            .iter()
            .any(|definition| definition.scope == scope)
        {
            return Err(ManagementCatalogError::MissingDefinition(scope.name()));
        }
    }

    Ok(())
}

/// `resource.action`, or `resource.section.action` for one part of a resource.
fn valid_management_name_shape(name: &str) -> bool {
    matches!(name.split('.').count(), 2 | 3) && name.split('.').all(valid_segment)
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[must_use]
pub fn m2m_allowed_scopes() -> Vec<ManagementScope> {
    ManagementScope::ALL
        .into_iter()
        .filter(|scope| scope.m2m_allowed())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        HUMAN_ONLY_SCOPES, HumanAuthenticationRequirement, ManagementScope, ManagementScopeError,
        m2m_allowed_scopes, validate_catalog,
    };

    #[test]
    fn plural_management_resource_names_are_not_aliases() {
        for name in [
            "users.read",
            "sessions.read",
            "roles.write",
            "groups.write",
            "group_members.write",
            "client_credentials.write",
            "client.scopes",
        ] {
            assert!(
                ManagementScope::parse(name).is_err(),
                "unexpected alias: {name}"
            );
        }
    }

    #[test]
    fn trusted_catalog_is_internally_consistent() {
        validate_catalog().expect("trusted catalog must be internally consistent");
    }

    #[test]
    fn machine_set_excludes_all_human_only_scopes() {
        let m2m: BTreeSet<_> = m2m_allowed_scopes().into_iter().collect();
        let human_only: BTreeSet<_> = HUMAN_ONLY_SCOPES.into_iter().collect();
        assert!(m2m.is_disjoint(&human_only));
        for scope in &m2m {
            assert!(!scope.is_human_only(), "{scope}");
            assert!(!matches!(
                scope.human_authentication(),
                HumanAuthenticationRequirement::None
            ));
        }
    }

    #[test]
    fn group_scopes_have_exact_authentication_and_machine_boundaries() {
        for scope in [
            ManagementScope::GroupsRead,
            ManagementScope::GroupMembersRead,
            ManagementScope::RoleAssignmentsRead,
        ] {
            assert_eq!(
                scope.human_authentication(),
                HumanAuthenticationRequirement::Aal2,
                "{scope}"
            );
            assert!(scope.m2m_allowed(), "{scope}");
            assert!(!scope.is_human_only(), "{scope}");
        }
        for scope in [
            ManagementScope::GroupsWrite,
            ManagementScope::GroupsDelete,
            ManagementScope::GroupMembersWrite,
            ManagementScope::RoleAssignmentsWrite,
        ] {
            assert_eq!(
                scope.human_authentication(),
                HumanAuthenticationRequirement::RecentAal2,
                "{scope}"
            );
            assert!(!scope.m2m_allowed(), "{scope}");
            assert!(scope.is_human_only(), "{scope}");
        }
    }

    #[test]
    fn lookup_is_exact_match_only() {
        assert_eq!(
            ManagementScope::from_name("user.read"),
            Some(ManagementScope::UsersRead)
        );
        for name in [
            "user",
            "users.read",
            "user.read.extra",
            "user.read ",
            "User.read",
            "management.user.read",
        ] {
            assert_eq!(ManagementScope::from_name(name), None, "{name}");
            assert_eq!(
                ManagementScope::parse(name).unwrap_err(),
                ManagementScopeError::Unknown
            );
        }
    }

    #[test]
    fn owner_target_sensitive_scopes_are_explicit() {
        let expected = [ManagementScope::UsersWrite];
        for scope in ManagementScope::ALL {
            assert_eq!(
                scope.is_owner_target_sensitive(),
                expected.contains(&scope),
                "{scope}"
            );
        }
    }
}
