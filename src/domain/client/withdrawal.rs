//! Client security boundary and credential withdrawal policy.
//!
//! Determines which issued authorization artifacts must be permanently withdrawn
//! when a client's security settings, redirect URIs, or credentials change.

use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use super::{ClientCredentialOid, OAuthProtocolVersion};
use crate::protocol::SubjectType;

/// Scope of authorization artifacts to permanently withdraw after a client
/// lifecycle or configuration change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientWithdrawal {
    /// No artifacts are affected (e.g. display text, additive redirect URIs, logout settings).
    None,
    /// Only in-flight authorization flows are cancelled; issued access and refresh tokens remain valid.
    PendingFlows,
    /// All issued authorization artifacts (except registration access tokens) are withdrawn.
    All,
}

/// Security-relevant configuration of a client that pending flows or issued
/// credentials rely on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientSecuritySettings {
    pub subject_type: SubjectType,
    pub pairwise_sector_host: Option<String>,
    pub token_endpoint_auth_methods: Option<Vec<String>>,
    pub token_endpoint_auth_signing_algs: Vec<String>,
    pub allow_public_client_flow: bool,
    pub oauth_version: Option<OAuthProtocolVersion>,
    pub request_uris: Vec<String>,
    pub request_object_signing_algs: Vec<String>,
    pub request_object_encryption_algs: Vec<String>,
    pub request_object_encryption_encs: Vec<String>,
    pub response_types: Vec<String>,
    pub grant_types: Vec<String>,
    pub default_max_age: Option<i32>,
    pub require_auth_time: bool,
    pub default_acr_values: Vec<String>,
    pub require_pushed_authorization_requests: bool,
    pub skip_consent: bool,
}

/// Security-relevant snapshot of a client that pending flows or issued
/// credentials rely on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSecurityBoundary {
    pub settings: Option<ClientSecuritySettings>,
    pub platforms: BTreeMap<String, Vec<String>>,
    pub active_credentials: BTreeSet<ClientCredentialOid>,
}

impl ClientSecurityBoundary {
    /// Determine which authorization artifacts must be withdrawn when moving from
    /// `self` to `after`.
    #[must_use]
    pub fn withdrawal_for(&self, after: &Self) -> ClientWithdrawal {
        if !self.active_credentials.is_subset(&after.active_credentials) {
            return ClientWithdrawal::All;
        }

        let settings_withdrawal = match (&self.settings, &after.settings) {
            (None, None) => ClientWithdrawal::None,
            (Some(_), None) | (None, Some(_)) => ClientWithdrawal::All,
            (Some(before_settings), Some(after_settings)) => {
                let withdrawal = settings_withdrawal(before_settings, after_settings);
                if withdrawal == ClientWithdrawal::All {
                    return ClientWithdrawal::All;
                }
                if after_settings.subject_type == SubjectType::Pairwise
                    && pairwise_sector_host(before_settings).is_none()
                    && pairwise_sector_host(after_settings).is_none()
                    && platform_redirect_hosts(&self.platforms)
                        != platform_redirect_hosts(&after.platforms)
                {
                    return ClientWithdrawal::All;
                }
                withdrawal
            }
        };

        let platform_removed_uri = self.platforms.iter().any(|(platform, before_uris)| {
            let before_set: BTreeSet<&str> = before_uris.iter().map(String::as_str).collect();
            let after_set: BTreeSet<&str> = after
                .platforms
                .get(platform)
                .map(|uris| uris.iter().map(String::as_str).collect())
                .unwrap_or_default();
            !before_set.is_subset(&after_set)
        });
        let platform_withdrawal = if platform_removed_uri {
            ClientWithdrawal::PendingFlows
        } else {
            ClientWithdrawal::None
        };

        settings_withdrawal.max(platform_withdrawal)
    }
}

fn pairwise_sector_host(settings: &ClientSecuritySettings) -> Option<&str> {
    (settings.subject_type == SubjectType::Pairwise)
        .then_some(settings.pairwise_sector_host.as_deref())
        .flatten()
}

fn platform_redirect_hosts(platforms: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    platforms
        .values()
        .flatten()
        .filter_map(|uri| Url::parse(uri).ok()?.host_str().map(str::to_owned))
        .collect()
}

fn is_superset_or_equal(
    before: &[String],
    after: &[String],
    unrestricted_when_empty: bool,
) -> bool {
    let before_set: Option<BTreeSet<&str>> =
        (!before.is_empty()).then(|| before.iter().map(String::as_str).collect());
    let after_set: Option<BTreeSet<&str>> =
        (!after.is_empty()).then(|| after.iter().map(String::as_str).collect());
    if unrestricted_when_empty {
        match (before_set, after_set) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(b), Some(a)) => b.is_subset(&a),
        }
    } else {
        let b = before_set.unwrap_or_default();
        let a = after_set.unwrap_or_default();
        b.is_subset(&a)
    }
}

fn settings_withdrawal(
    before: &ClientSecuritySettings,
    after: &ClientSecuritySettings,
) -> ClientWithdrawal {
    if before.subject_type != after.subject_type
        || pairwise_sector_host(before) != pairwise_sector_host(after)
        || before.token_endpoint_auth_methods != after.token_endpoint_auth_methods
        || before.token_endpoint_auth_signing_algs != after.token_endpoint_auth_signing_algs
        || before.allow_public_client_flow != after.allow_public_client_flow
        || before.oauth_version != after.oauth_version
    {
        return ClientWithdrawal::All;
    }

    let tightened_pending = !is_superset_or_equal(&before.request_uris, &after.request_uris, true)
        || !is_superset_or_equal(
            &before.request_object_signing_algs,
            &after.request_object_signing_algs,
            true,
        )
        || !is_superset_or_equal(
            &before.request_object_encryption_algs,
            &after.request_object_encryption_algs,
            true,
        )
        || !is_superset_or_equal(
            &before.request_object_encryption_encs,
            &after.request_object_encryption_encs,
            true,
        )
        || !is_superset_or_equal(&before.response_types, &after.response_types, false)
        || !is_superset_or_equal(&before.grant_types, &after.grant_types, false)
        || before.default_max_age != after.default_max_age
        || before.require_auth_time != after.require_auth_time
        || before.default_acr_values != after.default_acr_values
        || before.require_pushed_authorization_requests
            != after.require_pushed_authorization_requests
        || before.skip_consent != after.skip_consent;

    if tightened_pending {
        ClientWithdrawal::PendingFlows
    } else {
        ClientWithdrawal::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_settings(
        subject_type: SubjectType,
        sector_host: Option<&str>,
    ) -> ClientSecuritySettings {
        ClientSecuritySettings {
            subject_type,
            pairwise_sector_host: (subject_type == SubjectType::Pairwise)
                .then(|| sector_host.map(str::to_owned))
                .flatten(),
            ..Default::default()
        }
    }

    #[test]
    fn client_boundary_follows_the_pairwise_sector_host_only() {
        let pairwise_a = ClientSecurityBoundary {
            settings: Some(base_settings(
                SubjectType::Pairwise,
                Some("sector-a.example.com"),
            )),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        let pairwise_b = ClientSecurityBoundary {
            settings: Some(base_settings(
                SubjectType::Pairwise,
                Some("sector-b.example.com"),
            )),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            pairwise_a.withdrawal_for(&pairwise_b),
            ClientWithdrawal::All
        );

        let moved_same_host = ClientSecurityBoundary {
            settings: Some(base_settings(
                SubjectType::Pairwise,
                Some("sector-a.example.com"),
            )),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            pairwise_a.withdrawal_for(&moved_same_host),
            ClientWithdrawal::None
        );

        let public_a = ClientSecurityBoundary {
            settings: Some(base_settings(
                SubjectType::Public,
                Some("sector-a.example.com"),
            )),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        let public_b = ClientSecurityBoundary {
            settings: Some(base_settings(
                SubjectType::Public,
                Some("sector-b.example.com"),
            )),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(public_a.withdrawal_for(&public_b), ClientWithdrawal::None);
    }

    #[test]
    fn client_boundary_classifies_three_withdrawal_tiers() {
        let base_settings = base_settings(SubjectType::Public, Some("sector.example.com"));
        let base = ClientSecurityBoundary {
            settings: Some(base_settings.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                vec!["https://app.example.com/callback".to_owned()],
            )]),
            active_credentials: BTreeSet::new(),
        };

        // Additive redirect URI -> None.
        let additive = ClientSecurityBoundary {
            settings: Some(base_settings.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                vec![
                    "https://app.example.com/callback".to_owned(),
                    "https://app.example.com/callback-2".to_owned(),
                ],
            )]),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&additive), ClientWithdrawal::None);

        // Removing a redirect URI -> PendingFlows.
        let removed_redirect = ClientSecurityBoundary {
            settings: Some(base_settings.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                vec!["https://app.example.com/other".to_owned()],
            )]),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&removed_redirect),
            ClientWithdrawal::PendingFlows
        );

        // Tightening request_object_signing_algs -> PendingFlows.
        let mut tightened_alg_settings = base_settings.clone();
        tightened_alg_settings.request_object_signing_algs = vec!["RS256".to_owned()];
        let tightened_alg = ClientSecurityBoundary {
            settings: Some(tightened_alg_settings),
            platforms: base.platforms.clone(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&tightened_alg),
            ClientWithdrawal::PendingFlows
        );

        // Changing token_endpoint_auth_methods -> All.
        let mut auth_changed_settings = base_settings;
        auth_changed_settings.token_endpoint_auth_methods =
            Some(vec!["private_key_jwt".to_owned()]);
        let auth_changed = ClientSecurityBoundary {
            settings: Some(auth_changed_settings),
            platforms: base.platforms.clone(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&auth_changed), ClientWithdrawal::All);

        // Pairwise without sector_identifier_uri derives sub from redirect hosts -> All on host change.
        let pairwise_no_sector = ClientSecuritySettings {
            subject_type: SubjectType::Pairwise,
            pairwise_sector_host: None,
            ..Default::default()
        };
        let pairwise_a = ClientSecurityBoundary {
            settings: Some(pairwise_no_sector.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                vec!["https://app-a.example.com/callback".to_owned()],
            )]),
            active_credentials: BTreeSet::new(),
        };
        let pairwise_b = ClientSecurityBoundary {
            settings: Some(pairwise_no_sector),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                vec![
                    "https://app-a.example.com/callback".to_owned(),
                    "https://app-b.example.com/callback".to_owned(),
                ],
            )]),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            pairwise_a.withdrawal_for(&pairwise_b),
            ClientWithdrawal::All
        );
    }

    #[test]
    fn revoked_credential_or_missing_metadata_withdraws_all() {
        let cred = ClientCredentialOid::generate();
        let before = ClientSecurityBoundary {
            settings: Some(ClientSecuritySettings::default()),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::from([cred]),
        };
        let after_revoked = ClientSecurityBoundary {
            settings: Some(ClientSecuritySettings::default()),
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(before.withdrawal_for(&after_revoked), ClientWithdrawal::All);

        let after_no_meta = ClientSecurityBoundary {
            settings: None,
            platforms: BTreeMap::new(),
            active_credentials: BTreeSet::from([cred]),
        };
        assert_eq!(before.withdrawal_for(&after_no_meta), ClientWithdrawal::All);
    }
}
