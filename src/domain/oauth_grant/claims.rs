//! Typed OIDC Core §5.5 `claims` request parameter models.

use std::collections::BTreeMap;

/// Arbitrary JSON-compatible claim match value defined by OIDC Core §5.5.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ClaimValue>),
    Object(BTreeMap<String, ClaimValue>),
}

/// Requested requirements for an individual claim (OIDC Core §5.5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimRequestSpec {
    pub essential: bool,
    pub value: Option<ClaimValue>,
    pub values: Option<Vec<ClaimValue>>,
    pub extra: BTreeMap<String, ClaimValue>,
}

impl ClaimRequestSpec {
    /// Constructs a bare claim request (`null` in wire format).
    #[must_use]
    pub fn bare() -> Self {
        Self::default()
    }

    /// Constructs an essential claim request (`{"essential": true}`).
    #[must_use]
    pub fn essential() -> Self {
        Self {
            essential: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn is_essential(&self) -> bool {
        self.essential
    }

    #[must_use]
    pub fn is_bare(&self) -> bool {
        !self.essential && self.value.is_none() && self.values.is_none() && self.extra.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimRequestMap {
    claims: BTreeMap<String, ClaimRequestSpec>,
}

impl ClaimRequestMap {
    #[must_use]
    pub fn new(claims: BTreeMap<String, ClaimRequestSpec>) -> Self {
        Self { claims }
    }

    #[must_use]
    pub fn claims(&self) -> &BTreeMap<String, ClaimRequestSpec> {
        &self.claims
    }

    pub fn essential_claim_names(&self) -> impl Iterator<Item = &str> {
        self.claims
            .iter()
            .filter(|(_, spec)| spec.is_essential())
            .map(|(name, _)| name.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimsRequestSection {
    IdToken,
    UserInfo,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimsRequest {
    pub id_token: Option<ClaimRequestMap>,
    pub userinfo: Option<ClaimRequestMap>,
}

impl ClaimsRequest {
    #[must_use]
    pub fn essential_claim_names(&self, sections: &[ClaimsRequestSection]) -> Vec<&str> {
        let mut names = Vec::new();
        for section in sections {
            let map = match section {
                ClaimsRequestSection::IdToken => self.id_token.as_ref(),
                ClaimsRequestSection::UserInfo => self.userinfo.as_ref(),
            };
            if let Some(map) = map {
                names.extend(map.essential_claim_names());
            }
        }
        names
    }
}
