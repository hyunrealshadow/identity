use std::collections::BTreeMap;

use identity_application::openid_connect::device::DeviceVerificationStatus;
use identity_domain::{
    authorization::ScopeDescription,
    openid_connect::{ScopeSet, model::claim::StandardScopes},
};
use identity_infrastructure::observability::context::current_request_correlation;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConsentDecision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeDisplay {
    pub code: String,
    pub name: String,
    pub names: BTreeMap<String, String>,
    pub description: String,
    pub descriptions: BTreeMap<String, String>,
    pub essential: bool,
    pub previously_granted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsentPageData {
    pub login_id: String,
    pub account: ConsentAccount,
    pub client_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub scopes: Vec<ScopeDisplay>,
    pub csrf_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_locales: Option<Vec<String>>,
}

/// Consent decisions for both flows identify the bound login interaction.
#[derive(Debug, Clone, Deserialize)]
pub struct ConsentDecisionPayload {
    #[serde(default)]
    pub login_id: Option<String>,
    #[serde(default)]
    pub user_code: Option<String>,
    pub decision: ConsentDecision,
}

/// Account the consent decision is attributed to in either authorization flow.
#[derive(Debug, Clone, Serialize)]
pub struct ConsentAccount {
    pub name: String,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
}

/// Device verification page data for a session-bound login interaction.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceConsentPageData {
    pub login_id: String,
    pub user_code: String,
    pub status: DeviceVerificationStatus,
    pub consent_required: bool,
    pub client_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub scopes: Vec<ScopeDisplay>,
    pub csrf_token: String,
    /// Session behind the browser that is answering: the account the decision
    /// is recorded against.
    pub account: ConsentAccount,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsentApiResponse {
    pub status: &'static str,
    pub continue_uri: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormPostField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormPostPageData {
    pub title: String,
    pub message: String,
    pub action: String,
    pub fields: Vec<FormPostField>,
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorPageData {
    pub status_code: u16,
    pub oauth_error_code: Option<String>,
    pub error_code: Option<u32>,
    pub title: String,
    pub message: String,
    pub details: Vec<String>,
    /// Correlation of the request that failed, for support.
    pub request_id: Option<String>,
    pub trace_id: Option<String>,
}

impl ErrorPageData {
    /// Page data carrying the current request's real correlation IDs.
    #[must_use]
    pub fn new(
        status_code: u16,
        oauth_error_code: Option<String>,
        error_code: Option<u32>,
        title: String,
        message: String,
    ) -> Self {
        let correlation = current_request_correlation();
        Self {
            status_code,
            oauth_error_code,
            error_code,
            title,
            message,
            details: Vec::new(),
            request_id: correlation.as_ref().map(|value| value.request_id.clone()),
            trace_id: correlation.and_then(|value| value.trace_id),
        }
    }
}

pub fn build_scope_display(
    scope: &ScopeSet,
    previously_granted: &[String],
    descriptions: &[ScopeDescription],
) -> Vec<ScopeDisplay> {
    scope
        .names()
        .into_iter()
        .map(|name| {
            let metadata = descriptions.iter().find(|entry| entry.code == name);
            ScopeDisplay {
                code: name.to_owned(),
                name: metadata.map_or_else(|| name.to_owned(), |entry| entry.name.clone()),
                names: metadata.map_or_else(Default::default, |entry| entry.names.clone()),
                description: metadata.map_or_else(String::new, |entry| entry.description.clone()),
                descriptions: metadata
                    .map_or_else(Default::default, |entry| entry.descriptions.clone()),
                essential: name == StandardScopes::OPENID,
                previously_granted: previously_granted.iter().any(|granted| granted == name),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use identity_domain::openid_connect::ScopeSet;

    use super::build_scope_display;

    #[test]
    fn build_scope_display_marks_openid_as_essential() {
        let scopes = build_scope_display(&ScopeSet::parse("openid profile").unwrap(), &[], &[]);

        assert_eq!(scopes[0].name, "openid");
        assert!(scopes[0].essential);
        assert_eq!(scopes[1].name, "profile");
    }

    #[test]
    fn build_scope_display_includes_address_and_phone() {
        let scopes =
            build_scope_display(&ScopeSet::parse("openid address phone").unwrap(), &[], &[]);
        let names = scopes
            .iter()
            .map(|scope| scope.name.as_str())
            .collect::<Vec<_>>();

        assert_eq!(names, vec!["openid", "address", "phone"]);
    }

    #[test]
    fn scope_display_distinguishes_remembered_and_new_permissions() {
        let requested = ScopeSet::parse("openid profile email").unwrap();
        let scopes = build_scope_display(
            &requested,
            &["openid".into(), "email".into(), "phone".into()],
            &[],
        );
        let statuses = scopes
            .iter()
            .map(|scope| (scope.name.as_str(), scope.previously_granted))
            .collect::<Vec<_>>();
        assert_eq!(
            statuses,
            vec![("openid", true), ("profile", false), ("email", true)]
        );
    }

    #[test]
    fn scope_display_does_not_assume_essential_permissions_were_approved() {
        let requested = ScopeSet::parse("openid profile").unwrap();
        assert!(
            build_scope_display(&requested, &[], &[])
                .iter()
                .all(|scope| !scope.previously_granted)
        );
        assert!(
            build_scope_display(&requested, &["openid".into(), "profile".into()], &[])
                .iter()
                .all(|scope| scope.previously_granted)
        );
    }
}
