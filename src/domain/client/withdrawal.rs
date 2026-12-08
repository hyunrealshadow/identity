//! Client security boundary and credential withdrawal policy.
//!
//! Determines which issued authorization artifacts must be permanently withdrawn
//! when a client's security settings, redirect URIs, or credentials change.

use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use super::{
    ClientCredentialOid, OpenIdConnectClientMetadata, OpenIdConnectClientPlatform,
    OpenIdConnectClientPlatformType,
};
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

/// Security-relevant snapshot of a client that pending flows or issued
/// credentials rely on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSecurityBoundary {
    pub metadata: Option<OpenIdConnectClientMetadata>,
    pub platforms: Vec<OpenIdConnectClientPlatform>,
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

        let settings_withdrawal = match (&self.metadata, &after.metadata) {
            (None, None) => ClientWithdrawal::None,
            (Some(_), None) | (None, Some(_)) => ClientWithdrawal::All,
            (Some(before_meta), Some(after_meta)) => {
                let withdrawal = metadata_withdrawal(before_meta, after_meta);
                if withdrawal == ClientWithdrawal::All {
                    return ClientWithdrawal::All;
                }
                let after_subject = after_meta.subject_type.unwrap_or_default();
                if after_subject == SubjectType::Pairwise
                    && pairwise_sector_host(before_meta).is_none()
                    && pairwise_sector_host(after_meta).is_none()
                    && platform_redirect_hosts(&self.platforms)
                        != platform_redirect_hosts(&after.platforms)
                {
                    return ClientWithdrawal::All;
                }
                withdrawal
            }
        };

        let before_platforms = platform_redirect_map(&self.platforms);
        let after_platforms = platform_redirect_map(&after.platforms);
        let platform_removed_uri = before_platforms.iter().any(|(platform, before_uris)| {
            let after_uris = after_platforms.get(platform);
            match after_uris {
                Some(after_uris) => !before_uris.is_subset(after_uris),
                None => !before_uris.is_empty(),
            }
        });
        let platform_withdrawal = if platform_removed_uri {
            ClientWithdrawal::PendingFlows
        } else {
            ClientWithdrawal::None
        };

        settings_withdrawal.max(platform_withdrawal)
    }
}

fn pairwise_sector_host(metadata: &OpenIdConnectClientMetadata) -> Option<&str> {
    if metadata.subject_type.unwrap_or_default() != SubjectType::Pairwise {
        return None;
    }
    metadata
        .sector_identifier_uri
        .as_ref()
        .and_then(|uri| uri.host_str())
}

fn platform_redirect_hosts(platforms: &[OpenIdConnectClientPlatform]) -> BTreeSet<String> {
    platforms
        .iter()
        .flat_map(|platform| &platform.redirect_uris)
        .filter_map(|uri| Url::parse(uri).ok()?.host_str().map(str::to_owned))
        .collect()
}

fn platform_redirect_map(
    platforms: &[OpenIdConnectClientPlatform],
) -> BTreeMap<OpenIdConnectClientPlatformType, BTreeSet<&str>> {
    let mut map: BTreeMap<OpenIdConnectClientPlatformType, BTreeSet<&str>> = BTreeMap::new();
    for platform in platforms {
        map.entry(platform.platform)
            .or_default()
            .extend(platform.redirect_uris.iter().map(String::as_str));
    }
    map
}

fn slice_allows<T: PartialEq>(
    before: Option<&[T]>,
    after: Option<&[T]>,
    unrestricted_when_none: bool,
) -> bool {
    let before_non_empty = before.filter(|items| !items.is_empty());
    let after_non_empty = after.filter(|items| !items.is_empty());
    if unrestricted_when_none {
        match (before_non_empty, after_non_empty) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(b), Some(a)) => b.iter().all(|item| a.contains(item)),
        }
    } else {
        let b = before_non_empty.unwrap_or(&[]);
        let a = after_non_empty.unwrap_or(&[]);
        b.iter().all(|item| a.contains(item))
    }
}

fn metadata_withdrawal(
    before: &OpenIdConnectClientMetadata,
    after: &OpenIdConnectClientMetadata,
) -> ClientWithdrawal {
    if before.subject_type.unwrap_or_default() != after.subject_type.unwrap_or_default()
        || pairwise_sector_host(before) != pairwise_sector_host(after)
        || before.token_endpoint_auth_methods != after.token_endpoint_auth_methods
        || before
            .token_endpoint_auth_signing_algs
            .as_deref()
            .unwrap_or(&[])
            != after
                .token_endpoint_auth_signing_algs
                .as_deref()
                .unwrap_or(&[])
        || before.settings.allow_public_client_flow != after.settings.allow_public_client_flow
        || before.settings.oauth_version != after.settings.oauth_version
    {
        return ClientWithdrawal::All;
    }

    let tightened_pending = !slice_allows(
        before.request_uris.as_deref(),
        after.request_uris.as_deref(),
        true,
    ) || !slice_allows(
        before.request_object_signing_algs.as_deref(),
        after.request_object_signing_algs.as_deref(),
        true,
    ) || !slice_allows(
        before.request_object_encryption_algs.as_deref(),
        after.request_object_encryption_algs.as_deref(),
        true,
    ) || !slice_allows(
        before.request_object_encryption_encs.as_deref(),
        after.request_object_encryption_encs.as_deref(),
        true,
    ) || !slice_allows(
        before.response_types.as_deref(),
        after.response_types.as_deref(),
        false,
    ) || !slice_allows(
        before.grant_types.as_deref(),
        after.grant_types.as_deref(),
        false,
    ) || before.default_max_age != after.default_max_age
        || before.require_auth_time.unwrap_or(false) != after.require_auth_time.unwrap_or(false)
        || before.default_acr_values.as_deref().unwrap_or(&[])
            != after.default_acr_values.as_deref().unwrap_or(&[])
        || before.settings.require_pushed_authorization_requests
            != after.settings.require_pushed_authorization_requests
        || before.settings.skip_consent != after.settings.skip_consent;

    if tightened_pending {
        ClientWithdrawal::PendingFlows
    } else {
        ClientWithdrawal::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::OpenIdConnectClientSettings, key::JwsAlgorithm, protocol::TokenEndpointAuthMethod,
    };

    fn base_metadata(
        subject_type: Option<SubjectType>,
        sector_identifier_uri: Option<&str>,
    ) -> OpenIdConnectClientMetadata {
        OpenIdConnectClientMetadata {
            subject_type,
            sector_identifier_uri: sector_identifier_uri.map(|raw| Url::parse(raw).unwrap()),
            ..Default::default()
        }
    }

    #[test]
    fn client_boundary_follows_the_pairwise_sector_host_only() {
        let pairwise_a = ClientSecurityBoundary {
            metadata: Some(base_metadata(
                Some(SubjectType::Pairwise),
                Some("https://sector-a.example.com/list.json"),
            )),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        let pairwise_b = ClientSecurityBoundary {
            metadata: Some(base_metadata(
                Some(SubjectType::Pairwise),
                Some("https://sector-b.example.com/list.json"),
            )),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            pairwise_a.withdrawal_for(&pairwise_b),
            ClientWithdrawal::All
        );

        let moved = ClientSecurityBoundary {
            metadata: Some(base_metadata(
                Some(SubjectType::Pairwise),
                Some("https://sector-a.example.com/v2/list.json"),
            )),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(pairwise_a.withdrawal_for(&moved), ClientWithdrawal::None);

        let public_a = ClientSecurityBoundary {
            metadata: Some(base_metadata(
                Some(SubjectType::Public),
                Some("https://sector-a.example.com/list.json"),
            )),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        let public_b = ClientSecurityBoundary {
            metadata: Some(base_metadata(
                Some(SubjectType::Public),
                Some("https://sector-b.example.com/list.json"),
            )),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(public_a.withdrawal_for(&public_b), ClientWithdrawal::None);
    }

    #[test]
    fn client_boundary_classifies_three_withdrawal_tiers() {
        let base_meta = base_metadata(
            Some(SubjectType::Public),
            Some("https://sector.example.com/list.json"),
        );
        let base = ClientSecurityBoundary {
            metadata: Some(base_meta.clone()),
            platforms: vec![OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: vec!["https://app.example.com/callback".to_owned()],
            }],
            active_credentials: BTreeSet::new(),
        };

        // Additive redirect URI and logout settings -> None.
        let mut additive_meta = base_meta.clone();
        additive_meta.post_logout_redirect_uris =
            Some(vec![Url::parse("https://app.example.com/logout").unwrap()]);
        additive_meta.backchannel_logout_uri =
            Some(Url::parse("https://app.example.com/backchannel").unwrap());
        additive_meta.settings = OpenIdConnectClientSettings {
            cors_enabled: true,
            include_scoped_claims_in_id_token: true,
            include_scoped_claims_in_access_token: true,
            ..Default::default()
        };
        let additive = ClientSecurityBoundary {
            metadata: Some(additive_meta),
            platforms: vec![OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: vec![
                    "https://app.example.com/callback".to_owned(),
                    "https://app.example.com/callback-2".to_owned(),
                ],
            }],
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&additive), ClientWithdrawal::None);

        // Removing a redirect URI -> PendingFlows.
        let removed_redirect = ClientSecurityBoundary {
            metadata: Some(base_meta.clone()),
            platforms: vec![OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: vec!["https://app.example.com/other".to_owned()],
            }],
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&removed_redirect),
            ClientWithdrawal::PendingFlows
        );

        // Tightening request_object_signing_algs -> PendingFlows.
        let mut tightened_alg_meta = base_meta.clone();
        tightened_alg_meta.request_object_signing_algs =
            Some(vec![JwsAlgorithm::Asymmetric("RS256".parse().unwrap())]);
        let tightened_alg = ClientSecurityBoundary {
            metadata: Some(tightened_alg_meta),
            platforms: base.platforms.clone(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&tightened_alg),
            ClientWithdrawal::PendingFlows
        );

        // Changing token_endpoint_auth_methods or subject_type -> All.
        let mut auth_changed_meta = base_meta.clone();
        auth_changed_meta.token_endpoint_auth_methods =
            Some(vec![TokenEndpointAuthMethod::PrivateKeyJwt]);
        let auth_changed = ClientSecurityBoundary {
            metadata: Some(auth_changed_meta),
            platforms: base.platforms.clone(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&auth_changed), ClientWithdrawal::All);

        // Explicit defaults (None vs Some([]) / Some(false) / Some("public")) -> None.
        let mut defaults_meta = base_meta;
        defaults_meta.subject_type = None;
        defaults_meta.require_auth_time = Some(false);
        defaults_meta.request_uris = Some(Vec::new());
        defaults_meta.request_object_signing_algs = Some(Vec::new());
        defaults_meta.token_endpoint_auth_signing_algs = Some(Vec::new());
        defaults_meta.default_acr_values = Some(Vec::new());
        let defaults = ClientSecurityBoundary {
            metadata: Some(defaults_meta),
            platforms: base.platforms.clone(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&defaults), ClientWithdrawal::None);

        // Pairwise without sector_identifier_uri derives sub from redirect hosts -> All on host change.
        let pairwise_no_sector = base_metadata(Some(SubjectType::Pairwise), None);
        let pairwise_a = ClientSecurityBoundary {
            metadata: Some(pairwise_no_sector.clone()),
            platforms: vec![OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: vec!["https://app-a.example.com/callback".to_owned()],
            }],
            active_credentials: BTreeSet::new(),
        };
        let pairwise_b = ClientSecurityBoundary {
            metadata: Some(pairwise_no_sector),
            platforms: vec![OpenIdConnectClientPlatform {
                platform: OpenIdConnectClientPlatformType::Web,
                redirect_uris: vec![
                    "https://app-a.example.com/callback".to_owned(),
                    "https://app-b.example.com/callback".to_owned(),
                ],
            }],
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
            metadata: Some(OpenIdConnectClientMetadata::default()),
            platforms: Vec::new(),
            active_credentials: BTreeSet::from([cred]),
        };
        let after_revoked = ClientSecurityBoundary {
            metadata: Some(OpenIdConnectClientMetadata::default()),
            platforms: Vec::new(),
            active_credentials: BTreeSet::new(),
        };
        assert_eq!(before.withdrawal_for(&after_revoked), ClientWithdrawal::All);

        let after_no_meta = ClientSecurityBoundary {
            metadata: None,
            platforms: Vec::new(),
            active_credentials: BTreeSet::from([cred]),
        };
        assert_eq!(before.withdrawal_for(&after_no_meta), ClientWithdrawal::All);
    }
}
