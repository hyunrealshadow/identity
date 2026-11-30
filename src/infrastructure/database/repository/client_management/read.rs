//! Client management reads: records, keyset pages and credential metadata.

use std::collections::HashMap;

use chrono::Utc;
use identity_application::client::{
    ClientCredentialRecord, ClientFilter, ClientManagementRepositoryError, ClientOrder,
    ClientPlatform, ClientProtocolSettings, ClientQuery, ClientRecord,
};
use identity_domain::{
    client::model::ClientOid,
    openid_connect::OpenIdConnectCredentialType,
    pagination::{Page, PageItem, SortKey},
};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    sea_query::{Expr, ExprTrait},
};

use super::{
    advanced::advanced_from_metadata,
    support::{corrupt, storage},
};
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect::{Column as OpenIdConnectColumn, Entity as OpenIdConnectEntity},
        client_openid_connect_cors_origin::{
            Column as CorsOriginColumn, Entity as CorsOriginEntity,
        },
        client_openid_connect_credential::{
            Column as CredentialColumn, Entity as CredentialEntity, Model as CredentialModel,
        },
        client_openid_connect_platform::{Column as PlatformColumn, Entity as PlatformEntity},
    },
    repository::{
        keyset::{KeysetOrder, KeysetRows, KeysetSelect},
        openid_connect::mapping::{decode_client_text, to_metadata, to_platform},
        shared::decode_nonnullable_expiry,
        sql_support::contains_text,
    },
};

pub(super) const PROTOCOL: &str = "openid_connect";

/// Build complete records for client rows, loading their protocol rows in one
/// query per table. Order follows `models`.
pub(super) async fn load_records<C: ConnectionTrait>(
    db: &C,
    models: Vec<client::Model>,
) -> Result<Vec<ClientRecord>, ClientManagementRepositoryError> {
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
    let mut platforms = HashMap::<i64, Vec<ClientPlatform>>::new();
    for row in PlatformEntity::find()
        .filter(PlatformColumn::ClientId.is_in(ids.clone()))
        .order_by_asc(PlatformColumn::Platform)
        .all(db)
        .await
        .map_err(storage)?
    {
        let client_id = row.client_id;
        let platform = to_platform(row).map_err(|_| corrupt())?;
        platforms
            .entry(client_id)
            .or_default()
            .push(ClientPlatform {
                platform: platform.platform,
                redirect_uris: platform.redirect_uris,
            });
    }
    let mut origins = HashMap::<i64, Vec<String>>::new();
    for row in CorsOriginEntity::find()
        .filter(CorsOriginColumn::ClientId.is_in(ids))
        .order_by_asc(CorsOriginColumn::Origin)
        .all(db)
        .await
        .map_err(storage)?
    {
        origins.entry(row.client_id).or_default().push(row.origin);
    }

    models
        .into_iter()
        .map(|model| {
            let row = metadata.remove(&model.id).ok_or_else(corrupt)?;
            let metadata = to_metadata(row).map_err(|_| corrupt())?;
            // Empty while the client has no usable credential and no public flow.
            let methods = metadata.effective_token_endpoint_auth_methods().to_vec();
            Ok(ClientRecord {
                oid: model.oid,
                name: model.name,
                description: model.description.unwrap_or_default(),
                names: decode_client_text(model.names).map_err(|_| corrupt())?,
                descriptions: decode_client_text(model.descriptions).map_err(|_| corrupt())?,
                built_in: model.built_in,
                enabled: model.enabled,
                settings: ClientProtocolSettings {
                    platforms: platforms.remove(&model.id).unwrap_or_default(),
                    post_logout_redirect_uris: metadata
                        .post_logout_redirect_uris
                        .iter()
                        .flatten()
                        .map(ToString::to_string)
                        .collect(),
                    grant_types: metadata.effective_grant_types().to_vec(),
                    token_endpoint_auth_methods: methods,
                    allow_public_client_flow: metadata.settings.allow_public_client_flow,
                    require_pushed_authorization_requests: metadata
                        .settings
                        .require_pushed_authorization_requests,
                    skip_consent: metadata.settings.skip_consent,
                    cors_enabled: metadata.settings.cors_enabled,
                    oauth_version: metadata.settings.oauth_version,
                    include_scoped_claims_in_id_token: metadata
                        .settings
                        .include_scoped_claims_in_id_token,
                    include_scoped_claims_in_access_token: metadata
                        .settings
                        .include_scoped_claims_in_access_token,
                },
                advanced: advanced_from_metadata(&metadata),
                cors_origins: origins.remove(&model.id).unwrap_or_default(),
                version: model.version,
                created_at: model.created_at.with_timezone(&Utc),
                updated_at: model.updated_at.map(|value| value.with_timezone(&Utc)),
            })
        })
        .collect()
}

pub(super) async fn find_model<C: ConnectionTrait>(
    db: &C,
    oid: ClientOid,
) -> Result<Option<client::Model>, ClientManagementRepositoryError> {
    ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .one(db)
        .await
        .map_err(storage)
}

pub(super) async fn find_record<C: ConnectionTrait>(
    db: &C,
    oid: ClientOid,
) -> Result<Option<ClientRecord>, ClientManagementRepositoryError> {
    let Some(model) = find_model(db, oid).await? else {
        return Ok(None);
    };
    Ok(load_records(db, vec![model]).await?.pop())
}

pub(super) async fn find_records<C: ConnectionTrait>(
    db: &C,
    oids: Vec<ClientOid>,
) -> Result<Vec<ClientRecord>, ClientManagementRepositoryError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let models = ClientEntity::find()
        .filter(ClientColumn::Oid.is_in(oids))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .all(db)
        .await
        .map_err(storage)?;
    load_records(db, models).await
}

pub(super) fn credential_record(
    model: CredentialModel,
) -> Result<ClientCredentialRecord, ClientManagementRepositoryError> {
    Ok(ClientCredentialRecord {
        oid: model.oid,
        kind: model
            .r#type
            .parse::<OpenIdConnectCredentialType>()
            .map_err(|_| corrupt())?,
        // Older secret hints were stored with a mask prefix; the presentation
        // masks now, so only the identifying characters are returned.
        hint: model.hint.trim_start_matches('•').to_owned(),
        expires_at: decode_nonnullable_expiry(model.expires_at),
        revoked_at: model.revoked_at.map(|value| value.with_timezone(&Utc)),
        created_at: model.created_at.with_timezone(&Utc),
    })
}

pub(super) async fn list_credentials<C: ConnectionTrait>(
    db: &C,
    client_id: i64,
) -> Result<Vec<ClientCredentialRecord>, ClientManagementRepositoryError> {
    CredentialEntity::find()
        .filter(CredentialColumn::ClientId.eq(client_id))
        .filter(CredentialColumn::RevokedAt.is_null())
        .order_by_desc(CredentialColumn::CreatedAt)
        .order_by_desc(CredentialColumn::Id)
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(credential_record)
        .collect()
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
) -> Result<u64, ClientManagementRepositoryError> {
    filtered(&filter).count(db).await.map_err(storage)
}

pub(super) async fn list<C: ConnectionTrait>(
    db: &C,
    query: ClientQuery,
) -> Result<Page<ClientRecord>, ClientManagementRepositoryError> {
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
                SortKey::created_at_id(model.created_at.with_timezone(&Utc), model.id)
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
