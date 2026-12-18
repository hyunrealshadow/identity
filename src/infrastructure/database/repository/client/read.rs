//! Client reads: protocol lookups, logout queries, management records, and keyset pages.

use super::openid_connect_row::openid_connect_row_of;
use std::collections::{BTreeMap, HashMap};

use identity_domain::{
    authentication::SessionOid,
    client::{
        ClientCredentialOid, ClientFilter, ClientOid, ClientOrder, ClientQuery,
        ClientRepositoryError, ClientSecurityBoundary, ClientSecuritySettings, OpenIdConnectClient,
        OpenIdConnectClientPlatform,
    },
    pagination::{Page, PageItem, SortKey},
    protocol::SubjectType,
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect,
    sea_query::{Expr, ExprTrait},
};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use super::codec::{decode_settings, to_client, to_metadata, to_platform};
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect::{Column as OpenIdConnectColumn, Entity as OpenIdConnectEntity},
        client_openid_connect_cors_origin::{
            Column as CorsOriginColumn, Entity as CorsOriginEntity,
        },
        client_openid_connect_credential::{
            Column as CredentialColumn, Entity as CredentialEntity,
        },
        client_openid_connect_platform::{Column as PlatformColumn, Entity as PlatformEntity},
        client_scope::{Column as ClientScopeColumn, Entity as ClientScopeEntity},
        login::{Column as LoginColumn, Entity as LoginEntity},
        scope::{Column as ScopeColumn, Entity as ScopeEntity},
        session::{Column as SessionColumn, Entity as SessionEntity},
    },
    repository::{
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        sql_support::contains_text,
    },
};

pub(super) const PROTOCOL: &str = "openid_connect";

pub(super) enum LogoutChannel {
    Front,
    Back,
}

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> ClientRepositoryError {
    ClientRepositoryError::Storage(Box::new(error))
}

/// Build complete `OpenIdConnectClient` aggregates for client rows, loading
/// their protocol, platform, and CORS origin rows in one query per table.
pub(super) async fn load_records<C: ConnectionTrait>(
    db: &C,
    models: Vec<client::Model>,
) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
    if models.is_empty() {
        return Ok(Vec::new());
    }
    let ids = models.iter().map(|model| model.id).collect::<Vec<_>>();
    let mut metadata = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.is_in(ids.clone()))
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|row| (row.client_id, row))
        .collect::<HashMap<_, _>>();
    let client_of = metadata
        .values()
        .map(|row| (row.id, row.client_id))
        .collect::<HashMap<_, _>>();
    let mut platforms = HashMap::<i64, Vec<OpenIdConnectClientPlatform>>::new();
    for row in PlatformEntity::find()
        .filter(PlatformColumn::ClientOpenidConnectId.is_in(client_of.keys().copied()))
        .order_by_asc(PlatformColumn::Platform)
        .all(db)
        .await
        .map_err(storage)?
    {
        let client_id = client_of[&row.client_openid_connect_id];
        platforms
            .entry(client_id)
            .or_default()
            .push(to_platform(row)?);
    }
    let mut origins = HashMap::<i64, Vec<String>>::new();
    for row in CorsOriginEntity::find()
        .filter(CorsOriginColumn::ClientOpenidConnectId.is_in(client_of.keys().copied()))
        .order_by_asc(CorsOriginColumn::Origin)
        .all(db)
        .await
        .map_err(storage)?
    {
        origins
            .entry(client_of[&row.client_openid_connect_id])
            .or_default()
            .push(row.origin);
    }

    models
        .into_iter()
        .map(|model| {
            let client_id = model.id;
            let client_oid = ClientOid::from_uuid(model.oid);
            let row = metadata
                .remove(&client_id)
                .ok_or(ClientRepositoryError::MissingMetadata(client_oid))?;
            let aggregate = OpenIdConnectClient::new(
                to_client(model)?,
                to_metadata(row)?,
                platforms.remove(&client_id).unwrap_or_default(),
                Vec::new(),
            )
            .map_err(ClientRepositoryError::InvalidClient)?
            .with_cors_origins(origins.remove(&client_id).unwrap_or_default());
            Ok(aggregate)
        })
        .collect()
}

pub(super) async fn find_enabled_by_oid(
    db: &DatabaseConnection,
    oid: ClientOid,
) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
    let row = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        // A disabled client does not exist for any protocol interaction.
        .filter(ClientColumn::Enabled.eq(true))
        .find_also_related(OpenIdConnectEntity)
        .one(db)
        .await
        .map_err(storage)?;

    let Some((client_model, metadata_model)) = row else {
        return Ok(None);
    };
    let Some(metadata_model) = metadata_model else {
        return Err(ClientRepositoryError::MissingMetadata(oid));
    };

    let client_id = client_model.id;
    let platforms = PlatformEntity::find()
        .filter(PlatformColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)))
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(to_platform)
        .collect::<Result<Vec<_>, _>>()?;

    let assigned_scopes = ScopeEntity::find()
        .inner_join(ClientScopeEntity)
        .filter(ClientScopeColumn::ClientId.eq(client_id))
        .select_only()
        .column(ScopeColumn::Code)
        .into_tuple::<String>()
        .all(db)
        .await
        .map_err(storage)?;

    OpenIdConnectClient::new(
        to_client(client_model)?,
        to_metadata(metadata_model)?,
        platforms,
        assigned_scopes,
    )
    .map(Some)
    .map_err(ClientRepositoryError::InvalidClient)
}

pub(super) async fn find_logout_clients_by_session_oid(
    db: &DatabaseConnection,
    session_oid: SessionOid,
    channel: LogoutChannel,
) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
    let client_ids = LoginEntity::find()
        .inner_join(SessionEntity)
        .filter(SessionColumn::Oid.eq(Uuid::from(session_oid)))
        .select_only()
        .column(LoginColumn::ClientId)
        .distinct()
        .into_tuple::<i64>()
        .all(db)
        .await
        .map_err(storage)?;

    if client_ids.is_empty() {
        return Ok(Vec::new());
    }

    let channel_filter = match channel {
        LogoutChannel::Front => OpenIdConnectColumn::FrontchannelLogoutUri.is_not_null(),
        LogoutChannel::Back => OpenIdConnectColumn::BackchannelLogoutUri.is_not_null(),
    };
    let mut client_rows = ClientEntity::find()
        .filter(ClientColumn::Id.is_in(client_ids))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .filter(ClientColumn::Enabled.eq(true))
        .find_also_related(OpenIdConnectEntity)
        .filter(channel_filter)
        .all(db)
        .await
        .map_err(storage)?;

    if client_rows.is_empty() {
        return Ok(Vec::new());
    }

    client_rows.sort_by_key(|(client, _)| client.id);
    let matched_client_ids = client_rows
        .iter()
        .map(|(client, _)| client.id)
        .collect::<Vec<_>>();

    let client_of = client_rows
        .iter()
        .filter_map(|(client, metadata)| metadata.as_ref().map(|row| (row.id, client.id)))
        .collect::<HashMap<_, _>>();
    let platform_models = PlatformEntity::find()
        .filter(PlatformColumn::ClientOpenidConnectId.is_in(client_of.keys().copied()))
        .all(db)
        .await
        .map_err(storage)?;
    let mut platforms_by_client = BTreeMap::<i64, Vec<OpenIdConnectClientPlatform>>::new();
    for platform_model in platform_models {
        let client_id = client_of[&platform_model.client_openid_connect_id];
        platforms_by_client
            .entry(client_id)
            .or_default()
            .push(to_platform(platform_model)?);
    }

    let scope_rows = ClientScopeEntity::find()
        .inner_join(ScopeEntity)
        .filter(ClientScopeColumn::ClientId.is_in(matched_client_ids))
        .select_only()
        .column(ClientScopeColumn::ClientId)
        .column(ScopeColumn::Code)
        .into_tuple::<(i64, String)>()
        .all(db)
        .await
        .map_err(storage)?;
    let mut scopes_by_client = BTreeMap::<i64, Vec<String>>::new();
    for (client_id, scope_name) in scope_rows {
        scopes_by_client
            .entry(client_id)
            .or_default()
            .push(scope_name);
    }

    let mut clients = Vec::with_capacity(client_rows.len());
    for (client_model, metadata_model) in client_rows {
        let metadata_model = metadata_model.ok_or_else(|| {
            ClientRepositoryError::MissingMetadata(ClientOid::from_uuid(client_model.oid))
        })?;
        let client_id = client_model.id;
        clients.push(
            OpenIdConnectClient::new(
                to_client(client_model)?,
                to_metadata(metadata_model)?,
                platforms_by_client.remove(&client_id).unwrap_or_default(),
                scopes_by_client.remove(&client_id).unwrap_or_default(),
            )
            .map_err(ClientRepositoryError::InvalidClient)?,
        );
    }
    Ok(clients)
}

pub(super) async fn find_model<C: ConnectionTrait>(
    db: &C,
    oid: ClientOid,
) -> Result<Option<client::Model>, ClientRepositoryError> {
    ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .one(db)
        .await
        .map_err(storage)
}

pub(super) async fn find_record<C: ConnectionTrait>(
    db: &C,
    oid: ClientOid,
) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
    let Some(model) = find_model(db, oid).await? else {
        return Ok(None);
    };
    Ok(load_records(db, vec![model]).await?.pop())
}

pub(super) async fn find_records<C: ConnectionTrait>(
    db: &C,
    oids: Vec<ClientOid>,
) -> Result<Vec<OpenIdConnectClient>, ClientRepositoryError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let raw_oids = oids
        .into_iter()
        .map(|oid| oid.as_uuid())
        .collect::<Vec<_>>();
    let models = ClientEntity::find()
        .filter(ClientColumn::Oid.is_in(raw_oids))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .all(db)
        .await
        .map_err(storage)?;
    load_records(db, models).await
}

fn filtered(filter: &ClientFilter) -> sea_orm::Select<ClientEntity> {
    let mut select = ClientEntity::find().filter(ClientColumn::Protocol.eq(PROTOCOL));
    if let Some(term) = &filter.query {
        select = select.filter(
            Condition::any()
                .add(contains_text(
                    Expr::col((ClientEntity, ClientColumn::Name)),
                    term,
                ))
                .add(
                    Expr::col((ClientEntity, ClientColumn::Oid))
                        .cast_as("text")
                        .eq(term.to_lowercase()),
                ),
        );
    }
    if let Some(enabled) = filter.enabled {
        select = select.filter(ClientColumn::Enabled.eq(enabled));
    }
    select
}

pub(super) async fn count<C: ConnectionTrait>(
    db: &C,
    filter: ClientFilter,
) -> Result<u64, ClientRepositoryError> {
    filtered(&filter).count(db).await.map_err(storage)
}

pub(super) async fn list<C: ConnectionTrait>(
    db: &C,
    query: ClientQuery,
) -> Result<Page<OpenIdConnectClient>, ClientRepositoryError> {
    let column = match query.order {
        ClientOrder::CreatedAtAsc | ClientOrder::CreatedAtDesc => ClientColumn::CreatedAt,
        ClientOrder::NameAsc | ClientOrder::NameDesc => ClientColumn::Name,
    };
    let order = KeysetOrder::new(
        (ClientEntity, column),
        (ClientEntity, ClientColumn::Id),
        query.order.is_descending(),
    );
    let models = filtered(&query.filter)
        .keyset(&order, &query.window)
        .map_err(storage)?
        .all(db)
        .await
        .map_err(storage)?;
    let (models, bounds) = KeysetRows::from_fetched(&query.window, models).take();
    let keys = models
        .iter()
        .map(|model| match query.order {
            ClientOrder::CreatedAtAsc | ClientOrder::CreatedAtDesc => {
                SortKey::created_at_id(model.created_at.instant(), model.id)
            }
            ClientOrder::NameAsc | ClientOrder::NameDesc => {
                SortKey::text_id(model.name.clone(), model.id)
            }
        })
        .collect::<Vec<_>>();
    let items = load_records(db, models)
        .await?
        .into_iter()
        .zip(keys)
        .map(|(item, cursor)| PageItem { cursor, item })
        .collect();
    Ok(bounds.into_page(items))
}

fn json_string_vec(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn json_optional_string_vec(value: Option<&Value>) -> Option<Vec<String>> {
    value.and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect()
    })
}

/// Load a client's security-relevant configuration, platform redirect URIs,
/// and active credential OIDs for withdrawal classification.
///
/// Tolerantly ignores non-security presentation fields so legacy or partial
/// rows never block updates or repairs.
pub(super) async fn load_security_boundary<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<ClientSecurityBoundary, DbErr> {
    let settings = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.eq(client_id))
        .one(db)
        .await?
        .map(|model| {
            let subject_type = model
                .subject_type
                .as_deref()
                .and_then(|raw| raw.parse::<SubjectType>().ok())
                .unwrap_or_default();
            let pairwise_sector_host = (subject_type == SubjectType::Pairwise)
                .then_some(model.sector_identifier_uri.as_deref())
                .flatten()
                .and_then(|uri| Url::parse(uri).ok()?.host_str().map(str::to_owned));
            let extra = decode_settings(model.settings).unwrap_or_default();
            ClientSecuritySettings {
                subject_type,
                pairwise_sector_host,
                token_endpoint_auth_methods: json_optional_string_vec(
                    model.token_endpoint_auth_methods.as_ref(),
                ),
                token_endpoint_auth_signing_algs: json_string_vec(
                    model.token_endpoint_auth_signing_algs.as_ref(),
                ),
                allow_public_client_flow: extra.allow_public_client_flow,
                oauth_version: extra.oauth_version,
                request_uris: json_string_vec(model.request_uris.as_ref()),
                request_object_signing_algs: json_string_vec(
                    model.request_object_signing_algs.as_ref(),
                ),
                request_object_encryption_algs: json_string_vec(
                    model.request_object_encryption_algs.as_ref(),
                ),
                request_object_encryption_encs: json_string_vec(
                    model.request_object_encryption_encs.as_ref(),
                ),
                response_types: json_string_vec(model.response_types.as_ref()),
                grant_types: json_string_vec(model.grant_types.as_ref()),
                default_max_age: model.default_max_age,
                require_auth_time: model.require_auth_time.unwrap_or(false),
                default_acr_values: json_string_vec(model.default_acr_values.as_ref()),
                require_pushed_authorization_requests: extra.require_pushed_authorization_requests,
                skip_consent: extra.skip_consent,
            }
        });
    let platforms = PlatformEntity::find()
        .filter(PlatformColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)))
        .all(db)
        .await?
        .into_iter()
        .map(|row| (row.platform, json_string_vec(row.redirect_uris.as_ref())))
        .collect();
    let active_credentials = CredentialEntity::find()
        .select_only()
        .column(CredentialColumn::Oid)
        .filter(
            CredentialColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(CredentialColumn::RevokedAt.is_null())
        .into_tuple::<Uuid>()
        .all(db)
        .await?
        .into_iter()
        .map(ClientCredentialOid::from_uuid)
        .collect();
    Ok(ClientSecurityBoundary {
        settings,
        platforms,
        active_credentials,
    })
}
