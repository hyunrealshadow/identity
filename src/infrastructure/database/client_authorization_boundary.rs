//! Live client scope ceilings and the withdrawal of issued credentials.
//!
//! A client's usable ceiling is exactly its live `client_scope` rows joined to
//! canonical `scope` rows and their owning resources; it applies whenever a
//! credential is used. Security events of the client or its user withdraw
//! credentials permanently.

use std::collections::{BTreeMap, BTreeSet};

use identity_domain::{
    client::model::ClientOid, openid_connect::model::client::OpenIdConnectClientSettings,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, JoinType, QueryFilter, QueryOrder,
    QuerySelect, QueryTrait, RelationTrait,
    sea_query::{Expr, Func},
};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use super::{
    entity::{
        client, client_authorization, client_openid_connect, client_openid_connect_credential,
        client_openid_connect_platform, client_scope, resource, scope,
    },
    query::jsonb_set,
};

/// Permanently withdraw the matching authorization artifacts.
pub(crate) async fn withdraw_artifacts<C: ConnectionTrait>(
    db: &C,
    matching: Condition,
) -> Result<(), DbErr> {
    use client_authorization::{Column, Entity};

    Entity::update_many()
        .col_expr(
            Column::RevokedAt,
            Func::coalesce([
                Expr::col((Entity, Column::RevokedAt)),
                Expr::current_timestamp(),
            ])
            .into(),
        )
        .col_expr(Column::UpdatedAt, Expr::current_timestamp())
        .col_expr(Column::Data, authority_withdrawn())
        .filter(matching)
        .exec(db)
        .await?;
    Ok(())
}

/// Artifact data recording that `revoked_at` came from a withdrawal rather than
/// from using up a single-use artifact, whose successors may still be issued.
pub(crate) fn authority_withdrawn() -> Expr {
    jsonb_set(
        (
            client_authorization::Entity,
            client_authorization::Column::Data,
        ),
        "_authority_withdrawn",
        Expr::value(json!(true)),
    )
}

const PENDING_FLOW_TYPES: [&str; 5] = [
    "pushed_authorization_request",
    "authorization_request",
    "authorization_code",
    "device_authorization_request",
    "device_authorization",
];

/// Scope of authorization artifacts to permanently withdraw after a client
/// lifecycle or configuration change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ClientWithdrawal {
    /// No artifacts are affected (e.g. display text, additive redirect URIs, logout settings).
    None,
    /// Only in-flight authorization flows are cancelled; issued access and refresh tokens remain valid.
    PendingFlows,
    /// All issued authorization artifacts (except registration access tokens) are withdrawn.
    All,
}

/// Permanently withdraw every authorization artifact owned by one client.
///
/// `revoked_at` is coalesced rather than replaced so consumed/expired artifacts
/// keep their original fact. The `_authority_withdrawn` marker is added even to
/// already-revoked parents and is never removed. Registration access tokens
/// govern the separate client-registration endpoint; their lifecycle belongs to
/// registration rather than resource authorization.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(
        db.system = "postgresql",
        db.operation = "withdraw_client_authorization_artifacts"
    )
)]
pub(crate) async fn withdraw_client_authorizations<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<(), DbErr> {
    withdraw_artifacts(
        db,
        Condition::all()
            .add(client_authorization::Column::ClientId.eq(client_id))
            .add(client_authorization::Column::Type.ne("registration_access_token")),
    )
    .await
}

/// Permanently withdraw only pending authorization-flow artifacts owned by one
/// client, leaving already-issued access and refresh tokens intact.
#[tracing::instrument(
    skip_all,
    name = "db.query",
    fields(
        db.system = "postgresql",
        db.operation = "withdraw_client_pending_authorization_artifacts"
    )
)]
pub(crate) async fn withdraw_client_pending_authorizations<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<(), DbErr> {
    withdraw_artifacts(
        db,
        Condition::all()
            .add(client_authorization::Column::ClientId.eq(client_id))
            .add(client_authorization::Column::Type.is_in(PENDING_FLOW_TYPES)),
    )
    .await
}

/// Apply the computed [`ClientWithdrawal`] tier for `client_id`.
pub(crate) async fn apply_client_withdrawal<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
    withdrawal: ClientWithdrawal,
) -> Result<(), DbErr> {
    match withdrawal {
        ClientWithdrawal::None => Ok(()),
        ClientWithdrawal::PendingFlows => {
            withdraw_client_pending_authorizations(db, client_id).await
        }
        ClientWithdrawal::All => withdraw_client_authorizations(db, client_id).await,
    }
}

/// Security settings of a client that its pending flows or issued credentials
/// rely on.
#[derive(PartialEq)]
pub(crate) struct ClientBoundary {
    settings: Option<client_openid_connect::Model>,
    platforms: BTreeMap<String, serde_json::Value>,
    credentials: BTreeSet<Uuid>,
}

fn json_string_set(value: Option<&serde_json::Value>) -> Option<BTreeSet<&str>> {
    let arr = value?.as_array()?;
    let set: BTreeSet<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
    (!set.is_empty()).then_some(set)
}

fn json_string_vec(value: Option<&serde_json::Value>) -> Vec<&str> {
    value
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

fn platform_redirect_hosts(platforms: &BTreeMap<String, serde_json::Value>) -> BTreeSet<String> {
    platforms
        .values()
        .filter_map(|v| v.as_array())
        .flatten()
        .filter_map(|v| v.as_str())
        .filter_map(|uri| Url::parse(uri).ok()?.host_str().map(str::to_owned))
        .collect()
}

fn is_superset_or_equal(
    before: Option<&serde_json::Value>,
    after: Option<&serde_json::Value>,
    unrestricted_when_none: bool,
) -> bool {
    let before_set = json_string_set(before);
    let after_set = json_string_set(after);
    if unrestricted_when_none {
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

impl ClientBoundary {
    /// Determine which authorization artifacts must be withdrawn when moving from
    /// `self` to `after`.
    pub(crate) fn withdrawal_for(&self, after: &Self) -> ClientWithdrawal {
        if !self.credentials.is_subset(&after.credentials) {
            return ClientWithdrawal::All;
        }

        let settings_withdrawal = match (&self.settings, &after.settings) {
            (None, None) => ClientWithdrawal::None,
            (Some(_), None) | (None, Some(_)) => ClientWithdrawal::All,
            (Some(before_settings), Some(after_settings)) => {
                let withdrawal = Self::settings_withdrawal(before_settings, after_settings);
                if withdrawal == ClientWithdrawal::All {
                    return ClientWithdrawal::All;
                }
                let subject = after_settings.subject_type.as_deref().unwrap_or("public");
                if subject == "pairwise"
                    && before_settings.sector_identifier_uri.is_none()
                    && after_settings.sector_identifier_uri.is_none()
                    && platform_redirect_hosts(&self.platforms)
                        != platform_redirect_hosts(&after.platforms)
                {
                    return ClientWithdrawal::All;
                }
                withdrawal
            }
        };

        let platform_removed_uri = self.platforms.iter().any(|(platform, before_uris)| {
            let after_uris = after.platforms.get(platform);
            !is_superset_or_equal(Some(before_uris), after_uris, false)
        });
        let platform_withdrawal = if platform_removed_uri {
            ClientWithdrawal::PendingFlows
        } else {
            ClientWithdrawal::None
        };

        settings_withdrawal.max(platform_withdrawal)
    }

    fn settings_withdrawal(
        before: &client_openid_connect::Model,
        after: &client_openid_connect::Model,
    ) -> ClientWithdrawal {
        if before.subject_type.as_deref().unwrap_or("public")
            != after.subject_type.as_deref().unwrap_or("public")
            || before.sector_identifier_uri != after.sector_identifier_uri
            || before.token_endpoint_auth_methods != after.token_endpoint_auth_methods
            || json_string_vec(before.token_endpoint_auth_signing_algs.as_ref())
                != json_string_vec(after.token_endpoint_auth_signing_algs.as_ref())
        {
            return ClientWithdrawal::All;
        }

        let before_extra: OpenIdConnectClientSettings =
            serde_json::from_value(before.settings.clone()).unwrap_or_default();
        let after_extra: OpenIdConnectClientSettings =
            serde_json::from_value(after.settings.clone()).unwrap_or_default();

        if before_extra.allow_public_client_flow != after_extra.allow_public_client_flow
            || before_extra.oauth_version != after_extra.oauth_version
        {
            return ClientWithdrawal::All;
        }

        let tightened_pending = !is_superset_or_equal(
            before.request_uris.as_ref(),
            after.request_uris.as_ref(),
            true,
        ) || !is_superset_or_equal(
            before.request_object_signing_algs.as_ref(),
            after.request_object_signing_algs.as_ref(),
            true,
        ) || !is_superset_or_equal(
            before.request_object_encryption_algs.as_ref(),
            after.request_object_encryption_algs.as_ref(),
            true,
        ) || !is_superset_or_equal(
            before.request_object_encryption_encs.as_ref(),
            after.request_object_encryption_encs.as_ref(),
            true,
        ) || !is_superset_or_equal(
            before.response_types.as_ref(),
            after.response_types.as_ref(),
            false,
        ) || !is_superset_or_equal(
            before.grant_types.as_ref(),
            after.grant_types.as_ref(),
            false,
        ) || before.default_max_age != after.default_max_age
            || before.require_auth_time.unwrap_or(false)
                != after.require_auth_time.unwrap_or(false)
            || json_string_vec(before.default_acr_values.as_ref())
                != json_string_vec(after.default_acr_values.as_ref())
            || before_extra.require_pushed_authorization_requests
                != after_extra.require_pushed_authorization_requests
            || before_extra.skip_consent != after_extra.skip_consent;

        if tightened_pending {
            ClientWithdrawal::PendingFlows
        } else {
            ClientWithdrawal::None
        }
    }
}

pub(crate) async fn client_boundary<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<ClientBoundary, DbErr> {
    let settings = client_openid_connect::Entity::find()
        .filter(client_openid_connect::Column::ClientId.eq(client_id))
        .one(db)
        .await?
        .map(|model| {
            // Presentation and response formats, which no credential relies on.
            // Pairwise subjects derive from the sector's host alone.
            let sector_identifier_uri = model
                .sector_identifier_uri
                .filter(|_| model.subject_type.as_deref() == Some("pairwise"))
                .and_then(|uri| Url::parse(&uri).ok()?.host_str().map(str::to_owned));
            client_openid_connect::Model {
                contacts: None,
                logo_uri: None,
                client_uri: None,
                policy_uri: None,
                tos_uri: None,
                sector_identifier_uri,
                initiate_login_uri: None,
                id_token_signed_response_algs: None,
                id_token_encrypted_response_algs: None,
                id_token_encrypted_response_encs: None,
                userinfo_signed_response_algs: None,
                userinfo_encrypted_response_algs: None,
                userinfo_encrypted_response_encs: None,
                created_at: Default::default(),
                updated_at: None,
                ..model
            }
        });
    let platforms = client_openid_connect_platform::Entity::find()
        .filter(client_openid_connect_platform::Column::ClientId.eq(client_id))
        .all(db)
        .await?
        .into_iter()
        .map(|model| (model.platform, model.redirect_uris.unwrap_or_default()))
        .collect();
    let credentials = client_openid_connect_credential::Entity::find()
        .select_only()
        .column(client_openid_connect_credential::Column::Oid)
        .filter(client_openid_connect_credential::Column::ClientId.eq(client_id))
        .filter(client_openid_connect_credential::Column::RevokedAt.is_null())
        .into_tuple::<Uuid>()
        .all(db)
        .await?
        .into_iter()
        .collect();
    Ok(ClientBoundary {
        settings,
        platforms,
        credentials,
    })
}

/// Exact client-scope codes for one target resource.
///
/// Protocol scopes (`resource_id IS NULL`) apply globally, while API scopes are
/// included only when their owning resource is the target. A same-code scope in
/// another resource is never returned. With `client_granted_only`, only rows
/// granted to the client itself qualify; other rows merely bound requests made
/// on behalf of a user. An unknown client or resource has no scopes.
pub(crate) async fn client_scope_codes<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
    resource_uri: &str,
    client_granted_only: bool,
) -> Result<Vec<String>, DbErr> {
    let target_live = resource::Entity::find()
        .select_only()
        .expr(Expr::val(1))
        .filter(resource::Column::Uri.eq(resource_uri))
        .filter(resource::Column::Enabled.eq(true))
        .into_query();
    let mut scopes = client_scope::Entity::find()
        .select_only()
        .column(scope::Column::Code)
        .inner_join(client::Entity)
        .inner_join(scope::Entity)
        .join(JoinType::LeftJoin, scope::Relation::Resource.def())
        .filter(client::Column::Oid.eq(client_oid))
        .filter(client::Column::Enabled.eq(true))
        .filter(scope::Column::Enabled.eq(true))
        .filter(Expr::exists(target_live))
        .filter(
            Condition::any()
                .add(scope::Column::ResourceId.is_null())
                .add(
                    Condition::all()
                        .add(resource::Column::Enabled.eq(true))
                        .add(resource::Column::Uri.eq(resource_uri)),
                ),
        )
        .order_by_asc(scope::Column::Code);
    if client_granted_only {
        scopes = scopes.filter(client_scope::Column::ClientGranted.eq(true));
    }
    scopes.into_tuple::<String>().all(db).await
}

/// Resolve an enabled client OID to its internal id.
pub(crate) async fn enabled_client_id_by_oid<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
) -> Result<Option<i64>, DbErr> {
    client::Entity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(client_oid))
        .filter(client::Column::Enabled.eq(true))
        .into_tuple::<i64>()
        .one(db)
        .await
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase};
    use serde_json::json;

    use super::*;

    fn oidc_model(subject_type: &str, sector_identifier_uri: &str) -> client_openid_connect::Model {
        let now = Timestamp::now().into();
        client_openid_connect::Model {
            id: 1,
            client_id: 10,
            post_logout_redirect_uris: None,
            frontchannel_logout_uri: None,
            frontchannel_logout_session_required: None,
            backchannel_logout_uri: None,
            backchannel_logout_session_required: None,
            response_types: None,
            grant_types: None,
            contacts: None,
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            sector_identifier_uri: Some(sector_identifier_uri.to_owned()),
            subject_type: Some(subject_type.to_owned()),
            id_token_signed_response_algs: None,
            id_token_encrypted_response_algs: None,
            id_token_encrypted_response_encs: None,
            userinfo_signed_response_algs: None,
            userinfo_encrypted_response_algs: None,
            userinfo_encrypted_response_encs: None,
            request_object_signing_algs: None,
            request_object_encryption_algs: None,
            request_object_encryption_encs: None,
            token_endpoint_auth_methods: None,
            token_endpoint_auth_signing_algs: None,
            default_max_age: None,
            require_auth_time: None,
            default_acr_values: None,
            initiate_login_uri: None,
            request_uris: None,
            settings: json!({}),
            created_at: now,
            updated_at: None,
        }
    }

    async fn boundary_for(subject_type: &str, sector_identifier_uri: &str) -> ClientBoundary {
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[oidc_model(subject_type, sector_identifier_uri)]])
            .append_query_results([Vec::<client_openid_connect_platform::Model>::new()])
            .append_query_results([Vec::<BTreeMap<String, sea_orm::Value>>::new()])
            .into_connection();
        client_boundary(&db, 10).await.unwrap()
    }

    #[tokio::test]
    async fn client_boundary_follows_the_pairwise_sector_host_only() {
        let pairwise_a = boundary_for("pairwise", "https://sector-a.example.com/list.json").await;
        let pairwise_b = boundary_for("pairwise", "https://sector-b.example.com/list.json").await;
        assert_eq!(
            pairwise_a.withdrawal_for(&pairwise_b),
            ClientWithdrawal::All
        );
        let moved = boundary_for("pairwise", "https://sector-a.example.com/v2/list.json").await;
        assert_eq!(pairwise_a.withdrawal_for(&moved), ClientWithdrawal::None);

        let public_a = boundary_for("public", "https://sector-a.example.com/list.json").await;
        let public_b = boundary_for("public", "https://sector-b.example.com/list.json").await;
        assert_eq!(public_a.withdrawal_for(&public_b), ClientWithdrawal::None);
    }

    #[test]
    fn client_boundary_classifies_three_withdrawal_tiers() {
        let base_model = oidc_model("public", "https://sector.example.com/list.json");
        let base = ClientBoundary {
            settings: Some(base_model.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                json!(["https://app.example.com/callback"]),
            )]),
            credentials: BTreeSet::new(),
        };

        // Additive redirect URI and logout settings -> None.
        let mut additive_model = base_model.clone();
        additive_model.post_logout_redirect_uris = Some(json!(["https://app.example.com/logout"]));
        additive_model.backchannel_logout_uri =
            Some("https://app.example.com/backchannel".to_owned());
        additive_model.settings = json!({
            "cors_enabled": true,
            "include_scoped_claims_in_id_token": true,
            "include_scoped_claims_in_access_token": true,
        });
        let additive = ClientBoundary {
            settings: Some(additive_model),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                json!([
                    "https://app.example.com/callback",
                    "https://app.example.com/callback-2"
                ]),
            )]),
            credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&additive), ClientWithdrawal::None);

        // Removing a redirect URI -> PendingFlows.
        let removed_redirect = ClientBoundary {
            settings: Some(base_model.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                json!(["https://app.example.com/other"]),
            )]),
            credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&removed_redirect),
            ClientWithdrawal::PendingFlows
        );

        // Tightening request_object_signing_algs -> PendingFlows.
        let mut tightened_alg_model = base_model.clone();
        tightened_alg_model.request_object_signing_algs = Some(json!(["RS256"]));
        let tightened_alg = ClientBoundary {
            settings: Some(tightened_alg_model),
            platforms: base.platforms.clone(),
            credentials: BTreeSet::new(),
        };
        assert_eq!(
            base.withdrawal_for(&tightened_alg),
            ClientWithdrawal::PendingFlows
        );

        // Changing token_endpoint_auth_methods or subject_type -> All.
        let mut auth_changed_model = base_model.clone();
        auth_changed_model.token_endpoint_auth_methods = Some(json!(["private_key_jwt"]));
        let auth_changed = ClientBoundary {
            settings: Some(auth_changed_model),
            platforms: base.platforms.clone(),
            credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&auth_changed), ClientWithdrawal::All);

        // Explicit defaults (None vs Some([]) / Some(false) / Some("public")) -> None.
        let mut defaults_model = base_model;
        defaults_model.subject_type = None;
        defaults_model.require_auth_time = Some(false);
        defaults_model.request_uris = Some(json!([]));
        defaults_model.request_object_signing_algs = Some(json!([]));
        defaults_model.token_endpoint_auth_signing_algs = Some(json!([]));
        defaults_model.default_acr_values = Some(json!([]));
        let defaults = ClientBoundary {
            settings: Some(defaults_model),
            platforms: base.platforms.clone(),
            credentials: BTreeSet::new(),
        };
        assert_eq!(base.withdrawal_for(&defaults), ClientWithdrawal::None);

        // Pairwise without sector_identifier_uri derives sub from redirect hosts -> All on host change.
        let mut pairwise_no_sector = oidc_model("pairwise", "");
        pairwise_no_sector.sector_identifier_uri = None;
        let pairwise_a = ClientBoundary {
            settings: Some(pairwise_no_sector.clone()),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                json!(["https://app-a.example.com/callback"]),
            )]),
            credentials: BTreeSet::new(),
        };
        let pairwise_b = ClientBoundary {
            settings: Some(pairwise_no_sector),
            platforms: BTreeMap::from([(
                "web".to_owned(),
                json!([
                    "https://app-a.example.com/callback",
                    "https://app-b.example.com/callback"
                ]),
            )]),
            credentials: BTreeSet::new(),
        };
        assert_eq!(
            pairwise_a.withdrawal_for(&pairwise_b),
            ClientWithdrawal::All
        );
    }
}
