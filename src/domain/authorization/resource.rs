//! API resource, global scope catalog, and client scope assignment types.

use std::collections::BTreeMap;

use jiff::Timestamp;
use url::Url;
use uuid::Uuid;

use crate::{
    authorization::{
        authority::ManagementAuthority,
        ids::{ResourceOid, RoleOid, ScopeOid},
        metadata::{LocalizedMetadata, LocalizedText},
    },
    client::model::ClientOid,
    pagination::PageWindow,
};

/// One API resource plus its own UUID optimistic-lock version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResource {
    pub oid: ResourceOid,
    pub uri: String,
    pub name: String,
    pub enabled: bool,
    /// Read-only projection derived from scope rows owned by this resource.
    pub accepted_scopes: Vec<String>,
    /// `resource.version`; UUID optimistic lock.
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResourceFilter {
    pub query: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ResourceOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
    NameAsc,
    NameDesc,
    UriAsc,
    UriDesc,
}

impl ResourceOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
            Self::NameAsc => 2,
            Self::NameDesc => 3,
            Self::UriAsc => 4,
            Self::UriDesc => 5,
        }
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::CreatedAtAsc),
            1 => Some(Self::CreatedAtDesc),
            2 => Some(Self::NameAsc),
            3 => Some(Self::NameDesc),
            4 => Some(Self::UriAsc),
            5 => Some(Self::UriDesc),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc | Self::NameDesc | Self::UriDesc)
    }
}

#[derive(Debug, Clone)]
pub struct ResourceQuery {
    pub filter: ResourceFilter,
    pub order: ResourceOrder,
    pub window: PageWindow,
}

#[derive(Clone)]
pub struct CreateResourceTransaction {
    pub resource_oid: ResourceOid,
    pub uri: String,
    pub name: String,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct UpdateResourceTransaction {
    pub resource_oid: ResourceOid,
    pub name: Option<String>,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct ResourceStateTransaction {
    pub resource_oid: ResourceOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

/// One global scope catalog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub oid: ScopeOid,
    /// Owning API resource. `None` marks a protocol/identity scope.
    pub resource_oid: Option<ResourceOid>,
    /// Stable machine token used in protocol requests and assignments.
    pub code: String,
    /// Independent fallback name.
    pub name: String,
    pub names: Vec<LocalizedText>,
    /// Independent fallback description.
    pub description: String,
    pub descriptions: Vec<LocalizedText>,
    pub built_in: bool,
    pub enabled: bool,
    pub version: Uuid,
    pub created_at: Timestamp,
    pub updated_at: Option<Timestamp>,
}

impl Scope {
    #[must_use]
    pub fn metadata(&self) -> LocalizedMetadata {
        LocalizedMetadata {
            names: self.names.clone(),
            descriptions: self.descriptions.clone(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScopeFilter {
    /// Case-insensitive literal substring of the scope code only.
    pub query: Option<String>,
    pub built_in: Option<bool>,
    pub enabled: Option<bool>,
    /// Direct `scope.resource_id` ownership filter.
    pub resource_oid: Option<ResourceOid>,
    /// Roles that explicitly contain this scope.
    pub role_oid: Option<RoleOid>,
    /// Restrict to concrete, resource-owned API scopes. Excludes protocol scopes
    /// and wildcard selector definitions.
    pub api_only: bool,
    /// Restrict to concrete protocol/identity scopes owned by no resource.
    pub protocol_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ScopeOrder {
    CreatedAtAsc,
    #[default]
    CreatedAtDesc,
    CodeAsc,
    CodeDesc,
}

impl ScopeOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CreatedAtAsc => 0,
            Self::CreatedAtDesc => 1,
            Self::CodeAsc => 2,
            Self::CodeDesc => 3,
        }
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::CreatedAtAsc),
            1 => Some(Self::CreatedAtDesc),
            2 => Some(Self::CodeAsc),
            3 => Some(Self::CodeDesc),
            _ => None,
        }
    }

    #[must_use]
    pub const fn is_descending(self) -> bool {
        matches!(self, Self::CreatedAtDesc | Self::CodeDesc)
    }
}

#[derive(Debug, Clone)]
pub struct ScopeQuery {
    pub filter: ScopeFilter,
    pub order: ScopeOrder,
    pub window: PageWindow,
}

#[derive(Clone)]
pub struct CreateScopeTransaction {
    pub scope_oid: ScopeOid,
    pub resource_oid: ResourceOid,
    pub code: String,
    pub name: String,
    pub names: Vec<LocalizedText>,
    pub description: String,
    pub descriptions: Vec<LocalizedText>,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct UpdateScopeTransaction {
    pub scope_oid: ScopeOid,
    pub name: Option<String>,
    pub names: Option<Vec<LocalizedText>>,
    pub description: Option<String>,
    pub descriptions: Option<Vec<LocalizedText>>,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Clone)]
pub struct ScopeStateTransaction {
    pub scope_oid: ScopeOid,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

/// One client API-scope assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientScopeAssignment {
    pub scope_oid: ScopeOid,
    /// The client itself holds this scope, not only users acting through it.
    pub client_granted: bool,
}

#[derive(Debug, Clone)]
pub struct ClientScope {
    pub scope: Scope,
    pub client_granted: bool,
}

#[derive(Debug, Clone)]
pub struct ClientScopeQuery {
    pub client_oid: ClientOid,
    pub order: ScopeOrder,
    pub window: PageWindow,
}

#[derive(Clone)]
pub struct SetClientScopesTransaction {
    pub client_oid: ClientOid,
    pub scopes: Vec<ClientScopeAssignment>,
    pub expected_version: Uuid,
    pub authority: ManagementAuthority,
}

#[derive(Debug, Clone)]
pub struct ClientScopeSetResult {
    pub client_oid: ClientOid,
    pub version: Uuid,
    pub scopes: Vec<ClientScopeAssignment>,
}

/// A resource server accepted by this authorization server.
///
/// `scopes` is a read-only projection of the live, enabled canonical scope rows
/// owned by the resource. It is never a second authorization definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthResource {
    pub uri: String,
    pub scopes: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct ScopeDescription {
    pub code: String,
    pub name: String,
    pub names: BTreeMap<String, String>,
    pub description: String,
    /// BCP 47 language tag to consent description.
    pub descriptions: BTreeMap<String, String>,
}

/// RFC 3986 absolute URI, with exact identifier spelling preserved.
#[must_use]
pub fn valid_resource_uri(uri: &str) -> bool {
    let bytes = uri.as_bytes();
    if bytes.is_empty()
        || bytes
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-._~:/?[]@!$&'()*+,;=%".contains(b))
    {
        return false;
    }
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%'
            && (bytes.get(i + 1).is_none_or(|b| !b.is_ascii_hexdigit())
                || bytes.get(i + 2).is_none_or(|b| !b.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    // RFC 3986 reserves square brackets for IP literals in the authority.
    let Some((_, remainder)) = uri.split_once(':') else {
        return false;
    };
    let outside_authority = remainder.strip_prefix("//").map_or(remainder, |authority| {
        authority
            .find(['/', '?'])
            .map_or("", |index| &authority[index..])
    });
    if outside_authority.contains(['[', ']']) {
        return false;
    }
    Url::parse(uri).is_ok_and(|url| url.fragment().is_none())
}

#[cfg(test)]
mod tests {
    use super::valid_resource_uri;

    #[test]
    fn resource_identifiers_require_absolute_fragment_free_rfc3986_uris() {
        for uri in [
            "urn:identity:graphql",
            "https://api.example.com/",
            "https://api.example.com?tenant=1",
            "https://api.example.com/%23part",
        ] {
            assert!(valid_resource_uri(uri), "{uri}");
        }
        for uri in [
            "",
            "/relative",
            "https://api.example.com/#",
            "https://api.example.com/#part",
            "https://api.example.com/%",
            "https://api.example.com/%ZZ",
            "https://api.example.com/a b",
            "https://api.example.com/中文",
            " https://api.example.com",
            "urn:x\n",
            "urn:x[part]",
            "https://api.example.com/path[part]",
            "https://api.example.com/?q=[part]",
        ] {
            assert!(!valid_resource_uri(uri), "{uri}");
        }
    }
}
