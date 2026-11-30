//! Live client scope ceilings and the withdrawal of issued credentials.
//!
//! A client's usable ceiling is exactly its live `client_scope` rows joined to
//! canonical `scope` rows and their owning resources; it applies whenever a
//! credential is used. Security events of the client or its user withdraw
//! credentials permanently.

use std::collections::{BTreeMap, BTreeSet};

use identity_domain::client::model::ClientOid;
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DbErr, EntityTrait, JoinType, QueryFilter, QueryOrder,
    QuerySelect, RelationTrait,
    sea_query::{Expr, Func},
};
use serde_json::json;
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

/// Security settings of a client that its issued credentials rely on. A change
/// withdraws them; display text, scopes and additional credentials do not.
#[derive(PartialEq)]
pub(crate) struct ClientBoundary {
    settings: Option<client_openid_connect::Model>,
    platforms: BTreeMap<String, serde_json::Value>,
    credentials: BTreeSet<Uuid>,
}

impl ClientBoundary {
    /// Whether moving to `after` withdraws what was issued under `self`.
    pub(crate) fn withdrawn_by(&self, after: &Self) -> bool {
        self.settings != after.settings
            || self.platforms != after.platforms
            || !self.credentials.is_subset(&after.credentials)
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
        .map(|model| client_openid_connect::Model {
            // Presentation and response formats, which no credential relies on.
            // The sector identifier is compared by the subjects it moves.
            contacts: None,
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            sector_identifier_uri: None,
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
    let mut scopes = client_scope::Entity::find()
        .select_only()
        .column(scope::Column::Code)
        .inner_join(client::Entity)
        .inner_join(scope::Entity)
        .join(JoinType::LeftJoin, scope::Relation::Resource.def())
        .filter(client::Column::Oid.eq(client_oid))
        .filter(scope::Column::Enabled.eq(true))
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

/// Resolve a client OID to its internal id.
pub(crate) async fn client_id_by_oid<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
) -> Result<Option<i64>, DbErr> {
    client::Entity::find()
        .select_only()
        .column(client::Column::Id)
        .filter(client::Column::Oid.eq(client_oid))
        .into_tuple::<i64>()
        .one(db)
        .await
}
