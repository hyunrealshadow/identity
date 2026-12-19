//! Client management writes.
//!
//! Each write re-checks management authority on authoritative rows, locks the
//! client row, compares its UUID version, protects built-in clients, permanently
//! withdraws issued artifacts when the client's authorization boundary really
//! changes, replaces the version and appends the semantic audit fact before
//! committing. Display text never participates in the boundary, so profile edits
//! do not invalidate grants.

use super::openid_connect_row::openid_connect_row_of;
use identity_domain::{
    audit::{AuditAction, AuditRecord},
    authorization::{ManagementAuthority, ManagementScope},
    client::{
        ClientAdvancedSettings, ClientCredentialType, ClientEntityKind, ClientOid,
        ClientProtocolSettings, ClientRepositoryError, ClientStateTransaction, ClientWithdrawal,
        CreateClientTransaction, GrantType, OpenIdConnectClient, OpenIdConnectClientMetadata,
        OpenIdConnectClientPlatform, OpenIdConnectClientSettings, UpdateClientTransaction,
        cors_origins_for_client, default_protocol_scope_codes, derived_auth_methods,
        max_active_credentials,
    },
    protocol::SubjectType,
};
use jiff::Timestamp;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    ModelTrait, PaginatorTrait, QueryFilter, QuerySelect, Set, TransactionTrait,
};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::{
    codec::{decode_settings, encode_settings, to_metadata},
    read::{PROTOCOL, find_record, load_security_boundary},
};
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect,
        client_openid_connect::{Column as OpenIdConnectColumn, Entity as OpenIdConnectEntity},
        client_openid_connect_cors_origin,
        client_openid_connect_cors_origin::{
            Column as CorsOriginColumn, Entity as CorsOriginEntity,
        },
        client_openid_connect_credential::{
            Column as CredentialColumn, Entity as CredentialEntity,
        },
        client_openid_connect_platform,
        client_openid_connect_platform::{Column as PlatformColumn, Entity as PlatformEntity},
        client_scope,
        scope::{Column as ScopeColumn, Entity as ScopeEntity},
    },
    repository::{
        authorization::authority_guard::{append_guarded_audit, recheck_authority},
        localized,
        oauth_grant::withdrawal::apply_client_withdrawal,
    },
    timestamp::ToDb,
};

pub(super) fn storage(
    error: impl std::error::Error + Send + Sync + 'static,
) -> ClientRepositoryError {
    ClientRepositoryError::Storage(Box::new(error))
}

pub(super) async fn begin(
    db: &DatabaseConnection,
    authority: &ManagementAuthority,
    required: ManagementScope,
) -> Result<DatabaseTransaction, ClientRepositoryError> {
    let txn = db.begin().await.map_err(storage)?;
    recheck_authority(&txn, authority, required, None).await?;
    Ok(txn)
}

/// Lock one managed client for a write and enforce its optimistic lock.
pub(super) async fn lock_client(
    txn: &DatabaseTransaction,
    oid: ClientOid,
    expected_version: Uuid,
) -> Result<client::Model, ClientRepositoryError> {
    let model = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(ClientRepositoryError::NotFound(ClientEntityKind::Client))?;
    if model.built_in {
        return Err(ClientRepositoryError::BuiltInProtected);
    }
    if model.version != expected_version {
        return Err(ClientRepositoryError::VersionConflict {
            current_version: model.version,
        });
    }
    Ok(model)
}

/// Replace the version, withdraw issued artifacts when required, audit and
/// commit.
pub(super) async fn finish(
    txn: DatabaseTransaction,
    model: client::Model,
    withdrawal: ClientWithdrawal,
    action: AuditAction,
    authority: &ManagementAuthority,
) -> Result<(), ClientRepositoryError> {
    let client_id = model.id;
    let oid = model.oid;
    let name = model.name.clone();
    let mut active: client::ActiveModel = model.into();
    active.version = Set(Uuid::new_v4());
    active.updated_at = Set(Some(Timestamp::now().into()));
    active.update(&txn).await.map_err(storage)?;
    apply_client_withdrawal(&txn, client_id, withdrawal)
        .await
        .map_err(storage)?;
    append_guarded_audit(
        &txn,
        authority,
        AuditRecord::success(action, oid).label(name),
    )
    .await?;
    txn.commit().await.map_err(storage)
}

async fn reload(
    db: &DatabaseConnection,
    oid: ClientOid,
) -> Result<OpenIdConnectClient, ClientRepositoryError> {
    find_record(db, oid)
        .await?
        .ok_or(ClientRepositoryError::CorruptRecord)
}

fn grant_types_json(grants: &[GrantType]) -> Value {
    Value::Array(grants.iter().map(|grant| json!(grant.as_str())).collect())
}

/// Persist the protocol configuration. The stored settings JSON also carries
/// fields this surface does not edit; those keep their current value.
async fn write_protocol(
    txn: &DatabaseTransaction,
    client_id: i64,
    settings: &ClientProtocolSettings,
) -> Result<(), ClientRepositoryError> {
    let now = Timestamp::now();
    let existing = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.eq(client_id))
        .one(txn)
        .await
        .map_err(storage)?;
    let mut stored = match &existing {
        Some(row) => decode_settings(row.settings.clone())?,
        None => OpenIdConnectClientSettings::default(),
    };
    stored.require_pushed_authorization_requests = settings.require_pushed_authorization_requests;
    stored.skip_consent = settings.skip_consent;
    stored.cors_enabled = settings.cors_enabled;
    stored.allow_public_client_flow = settings.allow_public_client_flow;
    stored.oauth_version = settings.oauth_version;
    stored.access_token_format = settings.access_token_format;
    stored.include_scoped_claims_in_id_token = settings.include_scoped_claims_in_id_token;
    stored.include_scoped_claims_in_access_token = settings.include_scoped_claims_in_access_token;
    let stored_json = encode_settings(&stored)?;
    let response_types = if settings.grant_types.contains(&GrantType::AuthorizationCode) {
        json!(["code"])
    } else {
        json!([])
    };
    let post_logout = json!(settings.post_logout_redirect_uris);
    let openid_connect_id = match existing {
        Some(row) => {
            let id = row.id;
            let mut active: client_openid_connect::ActiveModel = row.into();
            active.grant_types = Set(Some(grant_types_json(&settings.grant_types)));
            active.response_types = Set(Some(response_types));
            active.post_logout_redirect_uris = Set(Some(post_logout));
            active.settings = Set(stored_json);
            active.updated_at = Set(Some(now.into()));
            active.update(txn).await.map_err(storage)?;
            id
        }
        None => {
            client_openid_connect::ActiveModel {
                client_id: Set(client_id),
                grant_types: Set(Some(grant_types_json(&settings.grant_types))),
                response_types: Set(Some(response_types)),
                token_endpoint_auth_methods: Set(Some(json!([]))),
                post_logout_redirect_uris: Set(Some(post_logout)),
                settings: Set(stored_json),
                created_at: Set(now.into()),
                ..Default::default()
            }
            .insert(txn)
            .await
            .map_err(storage)?
            .id
        }
    };

    PlatformEntity::delete_many()
        .filter(PlatformColumn::ClientOpenidConnectId.eq(openid_connect_id))
        .exec(txn)
        .await
        .map_err(storage)?;
    let mut platforms = Vec::with_capacity(settings.platforms.len());
    for platform in &settings.platforms {
        client_openid_connect_platform::ActiveModel {
            client_openid_connect_id: Set(openid_connect_id),
            platform: Set(platform.platform.to_string()),
            redirect_uris: Set(Some(json!(platform.redirect_uris))),
            created_at: Set(now.into()),
            ..Default::default()
        }
        .insert(txn)
        .await
        .map_err(storage)?;
        platforms.push(OpenIdConnectClientPlatform {
            platform: platform.platform,
            redirect_uris: platform.redirect_uris.clone(),
        });
    }

    CorsOriginEntity::delete_many()
        .filter(CorsOriginColumn::ClientOpenidConnectId.eq(openid_connect_id))
        .exec(txn)
        .await
        .map_err(storage)?;
    for origin in cors_origins_for_client(&stored, &platforms) {
        client_openid_connect_cors_origin::ActiveModel {
            client_openid_connect_id: Set(openid_connect_id),
            origin: Set(origin),
            created_at: Set(now.into()),
            ..Default::default()
        }
        .insert(txn)
        .await
        .map_err(storage)?;
    }
    sync_auth_methods(txn, client_id).await
}

/// Refuse a new credential when the client already holds the maximum number of
/// usable ones of that kind. Runs after the client row is locked, so
/// concurrent additions are serialized.
pub(super) async fn ensure_credential_capacity(
    txn: &DatabaseTransaction,
    client_id: i64,
    kind: &ClientCredentialType,
) -> Result<(), ClientRepositoryError> {
    let active = CredentialEntity::find()
        .select_only()
        .column(CredentialColumn::Id)
        .filter(
            CredentialColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(CredentialColumn::Type.eq(kind.to_string()))
        .filter(CredentialColumn::RevokedAt.is_null())
        .filter(CredentialColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .count(txn)
        .await
        .map_err(storage)?;
    let max = max_active_credentials(kind);
    if usize::try_from(active).unwrap_or(usize::MAX) >= max {
        return Err(ClientRepositoryError::CredentialLimitReached { max });
    }
    Ok(())
}

/// Re-derive the token endpoint methods from the client's usable credentials
/// and its public flow switch. Called inside every write that changes either,
/// so the stored methods never drift from what the client can actually prove.
pub(super) async fn sync_auth_methods(
    txn: &DatabaseTransaction,
    client_id: i64,
) -> Result<(), ClientRepositoryError> {
    let row = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.eq(client_id))
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(ClientRepositoryError::CorruptRecord)?;
    let settings = decode_settings(row.settings.clone())?;
    let usable: Vec<String> = CredentialEntity::find()
        .filter(
            CredentialColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(CredentialColumn::RevokedAt.is_null())
        .filter(CredentialColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .select_only()
        .column(CredentialColumn::Type)
        .into_tuple()
        .all(txn)
        .await
        .map_err(storage)?;
    let has = |kind: ClientCredentialType| usable.iter().any(|row| *row == kind.to_string());
    let methods = derived_auth_methods(
        has(ClientCredentialType::ClientSecret),
        has(ClientCredentialType::ClientPublicKey)
            || has(ClientCredentialType::ClientJsonWebKeySet),
        settings.allow_public_client_flow,
    );
    let methods = json!(methods.iter().map(ToString::to_string).collect::<Vec<_>>());
    if row.token_endpoint_auth_methods.as_ref() == Some(&methods) {
        return Ok(());
    }
    let mut active: client_openid_connect::ActiveModel = row.into();
    active.token_endpoint_auth_methods = Set(Some(methods));
    active.updated_at = Set(Some(Timestamp::now().into()));
    active.update(txn).await.map_err(storage)?;
    Ok(())
}

pub(super) async fn create(
    db: &DatabaseConnection,
    command: CreateClientTransaction,
) -> Result<OpenIdConnectClient, ClientRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = client::ActiveModel {
        oid: Set(command.client_oid.as_uuid()),
        protocol: Set(PROTOCOL.to_owned()),
        name: Set(command.name),
        names: Set(Some(localized::encode_text(&command.names))),
        description: Set((!command.description.is_empty()).then_some(command.description)),
        descriptions: Set(Some(localized::encode_text(&command.descriptions))),
        built_in: Set(false),
        enabled: Set(true),
        version: Set(Uuid::new_v4()),
        created_at: Set(Timestamp::now().into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(&txn)
    .await
    .map_err(storage)?;
    write_protocol(&txn, model.id, &command.settings).await?;
    assign_default_protocol_scopes(&txn, model.id, &command.settings).await?;
    append_guarded_audit(
        &txn,
        &command.authority,
        AuditRecord::success(AuditAction::ClientCreate, command.client_oid.as_uuid()),
    )
    .await?;
    txn.commit().await.map_err(storage)?;
    reload(db, command.client_oid).await
}

async fn assign_default_protocol_scopes(
    txn: &DatabaseTransaction,
    client_id: i64,
    settings: &ClientProtocolSettings,
) -> Result<(), ClientRepositoryError> {
    let codes = default_protocol_scope_codes(settings);
    if codes.is_empty() {
        return Ok(());
    }
    let scopes = ScopeEntity::find()
        .filter(ScopeColumn::Code.is_in(codes))
        .filter(ScopeColumn::ResourceId.is_null())
        .filter(ScopeColumn::BuiltIn.eq(true))
        .filter(ScopeColumn::Enabled.eq(true))
        .all(txn)
        .await
        .map_err(storage)?;
    for scope in scopes {
        client_scope::ActiveModel {
            client_id: Set(client_id),
            scope_id: Set(scope.id),
            client_granted: Set(false),
            created_at: Set(Timestamp::now().into()),
            ..Default::default()
        }
        .insert(txn)
        .await
        .map_err(storage)?;
    }
    Ok(())
}

pub(super) async fn update(
    db: &DatabaseConnection,
    command: UpdateClientTransaction,
) -> Result<OpenIdConnectClient, ClientRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let before = load_security_boundary(&txn, model.id)
        .await
        .map_err(storage)?;
    let mut active: client::ActiveModel = model.clone().into();
    if let Some(name) = command.name {
        active.name = Set(name);
    }
    if let Some(description) = command.description {
        active.description = Set((!description.is_empty()).then_some(description));
    }
    if let Some(names) = &command.names {
        active.names = Set(Some(localized::encode_text(names)));
    }
    if let Some(descriptions) = &command.descriptions {
        active.descriptions = Set(Some(localized::encode_text(descriptions)));
    }
    let model = active.update(&txn).await.map_err(storage)?;
    if let Some(settings) = &command.settings {
        write_protocol(&txn, model.id, settings).await?;
    }
    if let Some(advanced) = &command.advanced {
        let row = OpenIdConnectEntity::find()
            .filter(OpenIdConnectColumn::ClientId.eq(model.id))
            .one(&txn)
            .await
            .map_err(storage)?
            .ok_or(ClientRepositoryError::CorruptRecord)?;
        write_advanced(&txn, row, advanced).await?;
    }
    let after = load_security_boundary(&txn, model.id)
        .await
        .map_err(storage)?;
    let withdrawal = before.withdrawal_for(&after);
    finish(
        txn,
        model,
        withdrawal,
        AuditAction::ClientUpdate,
        &command.authority,
    )
    .await?;
    reload(db, command.client_oid).await
}

pub(super) async fn set_enabled(
    db: &DatabaseConnection,
    command: ClientStateTransaction,
    enabled: bool,
) -> Result<OpenIdConnectClient, ClientRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    if model.enabled == enabled {
        txn.commit().await.map_err(storage)?;
        return reload(db, command.client_oid).await;
    }
    let mut active: client::ActiveModel = model.into();
    active.enabled = Set(enabled);
    let model = active.update(&txn).await.map_err(storage)?;
    finish(
        txn,
        model,
        if enabled {
            ClientWithdrawal::None
        } else {
            ClientWithdrawal::All
        },
        AuditAction::toggle(
            enabled,
            AuditAction::ClientEnable,
            AuditAction::ClientDisable,
        ),
        &command.authority,
    )
    .await?;
    reload(db, command.client_oid).await
}

pub(super) async fn delete(
    db: &DatabaseConnection,
    command: ClientStateTransaction,
) -> Result<ClientOid, ClientRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsDelete).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let model_name = model.name.clone();
    super::credential::delete_client_credential_secrets(&txn, model.id)
        .await
        .map_err(storage)?;
    model.delete(&txn).await.map_err(storage)?;
    append_guarded_audit(
        &txn,
        &command.authority,
        AuditRecord::success(AuditAction::ClientDelete, command.client_oid.as_uuid())
            .label(model_name),
    )
    .await?;
    txn.commit().await.map_err(storage)?;
    Ok(command.client_oid)
}

fn canonical_uri(value: Option<&String>) -> Result<Option<String>, ClientRepositoryError> {
    value
        .map(|raw| {
            Url::parse(raw)
                .map(Url::into)
                .map_err(ClientRepositoryError::ParseUrl)
        })
        .transpose()
}

fn canonical_advanced(
    settings: &ClientAdvancedSettings,
) -> Result<ClientAdvancedSettings, ClientRepositoryError> {
    let mut canonical = settings.clone();
    for value in [
        &mut canonical.frontchannel_logout_uri,
        &mut canonical.backchannel_logout_uri,
        &mut canonical.logo_uri,
        &mut canonical.client_uri,
        &mut canonical.policy_uri,
        &mut canonical.tos_uri,
        &mut canonical.sector_identifier_uri,
        &mut canonical.initiate_login_uri,
    ] {
        *value = canonical_uri(value.as_ref())?;
    }
    canonical.request_uris = settings
        .request_uris
        .iter()
        .map(|raw| canonical_uri(Some(raw)).map(Option::unwrap_or_default))
        .collect::<Result<_, _>>()?;
    Ok(canonical)
}

fn list_to_strings<T: ToString>(values: Option<&[T]>) -> Vec<String> {
    values
        .map(|items| items.iter().map(ToString::to_string).collect())
        .unwrap_or_default()
}

fn advanced_from_metadata(metadata: &OpenIdConnectClientMetadata) -> ClientAdvancedSettings {
    ClientAdvancedSettings {
        frontchannel_logout_uri: metadata
            .frontchannel_logout_uri
            .as_ref()
            .map(ToString::to_string),
        frontchannel_logout_session_required: metadata
            .frontchannel_logout_session_required
            .unwrap_or(false),
        backchannel_logout_uri: metadata
            .backchannel_logout_uri
            .as_ref()
            .map(ToString::to_string),
        backchannel_logout_session_required: metadata
            .backchannel_logout_session_required
            .unwrap_or(false),
        logo_uri: metadata.logo_uri.as_ref().map(ToString::to_string),
        client_uri: metadata.client_uri.as_ref().map(ToString::to_string),
        policy_uri: metadata.policy_uri.as_ref().map(ToString::to_string),
        tos_uri: metadata.tos_uri.as_ref().map(ToString::to_string),
        contacts: metadata.contacts.clone().unwrap_or_default(),
        subject_type: metadata.subject_type.unwrap_or(SubjectType::Public),
        sector_identifier_uri: metadata
            .sector_identifier_uri
            .as_ref()
            .map(ToString::to_string),
        default_max_age: metadata.default_max_age,
        require_auth_time: metadata.require_auth_time.unwrap_or(false),
        default_acr_values: list_to_strings(metadata.default_acr_values.as_deref()),
        id_token_signed_response_algs: list_to_strings(
            metadata.id_token_signed_response_algs.as_deref(),
        ),
        access_token_signed_response_algs: list_to_strings(Some(
            &metadata.settings.access_token_signed_response_algs,
        )),
        id_token_encrypted_response_algs: list_to_strings(
            metadata.id_token_encrypted_response_algs.as_deref(),
        ),
        id_token_encrypted_response_encs: list_to_strings(
            metadata.id_token_encrypted_response_encs.as_deref(),
        ),
        userinfo_signed_response_algs: list_to_strings(
            metadata.userinfo_signed_response_algs.as_deref(),
        ),
        userinfo_encrypted_response_algs: list_to_strings(
            metadata.userinfo_encrypted_response_algs.as_deref(),
        ),
        userinfo_encrypted_response_encs: list_to_strings(
            metadata.userinfo_encrypted_response_encs.as_deref(),
        ),
        request_object_signing_algs: list_to_strings(
            metadata.request_object_signing_algs.as_deref(),
        ),
        request_object_encryption_algs: list_to_strings(
            metadata.request_object_encryption_algs.as_deref(),
        ),
        request_object_encryption_encs: list_to_strings(
            metadata.request_object_encryption_encs.as_deref(),
        ),
        request_uris: list_to_strings(metadata.request_uris.as_deref()),
        token_endpoint_auth_signing_algs: list_to_strings(
            metadata.token_endpoint_auth_signing_algs.as_deref(),
        ),
        initiate_login_uri: metadata
            .initiate_login_uri
            .as_ref()
            .map(ToString::to_string),
    }
}

fn opt_string(value: &Option<String>) -> Option<String> {
    value.clone()
}

fn opt_list(values: &[String]) -> Option<Value> {
    (!values.is_empty()).then(|| Value::Array(values.iter().cloned().map(Value::String).collect()))
}

async fn write_advanced(
    txn: &DatabaseTransaction,
    row: client_openid_connect::Model,
    next: &ClientAdvancedSettings,
) -> Result<(), ClientRepositoryError> {
    let current = advanced_from_metadata(&to_metadata(row.clone())?);
    let next = canonical_advanced(next)?;
    if current == next {
        return Ok(());
    }
    // Kept with the other client settings rather than in a column of its own.
    let settings =
        if current.access_token_signed_response_algs == next.access_token_signed_response_algs {
            None
        } else {
            let mut settings = decode_settings(row.settings.clone())?;
            settings.access_token_signed_response_algs = next
                .access_token_signed_response_algs
                .iter()
                .map(|value| value.parse())
                .collect::<Result<_, _>>()
                .map_err(|_| ClientRepositoryError::CorruptRecord)?;
            Some(encode_settings(&settings)?)
        };
    let mut active: client_openid_connect::ActiveModel = row.into();
    if let Some(settings) = settings {
        active.settings = Set(settings);
    }

    macro_rules! assign {
        ($field:ident, $column:ident, $encode:expr) => {
            if current.$field != next.$field {
                active.$column = Set($encode(&next.$field));
            }
        };
    }
    let flag = |value: &bool| value.then_some(true);
    assign!(frontchannel_logout_uri, frontchannel_logout_uri, opt_string);
    assign!(
        frontchannel_logout_session_required,
        frontchannel_logout_session_required,
        flag
    );
    assign!(backchannel_logout_uri, backchannel_logout_uri, opt_string);
    assign!(
        backchannel_logout_session_required,
        backchannel_logout_session_required,
        flag
    );
    assign!(logo_uri, logo_uri, opt_string);
    assign!(client_uri, client_uri, opt_string);
    assign!(policy_uri, policy_uri, opt_string);
    assign!(tos_uri, tos_uri, opt_string);
    assign!(contacts, contacts, |values: &Vec<String>| opt_list(values));
    assign!(subject_type, subject_type, |value: &SubjectType| {
        (*value != SubjectType::Public).then(|| value.to_string())
    });
    assign!(sector_identifier_uri, sector_identifier_uri, opt_string);
    assign!(default_max_age, default_max_age, |value: &Option<i32>| {
        *value
    });
    assign!(require_auth_time, require_auth_time, flag);
    assign!(default_acr_values, default_acr_values, |values: &Vec<
        String,
    >| opt_list(
        values
    ));
    assign!(
        id_token_signed_response_algs,
        id_token_signed_response_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        id_token_encrypted_response_algs,
        id_token_encrypted_response_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        id_token_encrypted_response_encs,
        id_token_encrypted_response_encs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        userinfo_signed_response_algs,
        userinfo_signed_response_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        userinfo_encrypted_response_algs,
        userinfo_encrypted_response_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        userinfo_encrypted_response_encs,
        userinfo_encrypted_response_encs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        request_object_signing_algs,
        request_object_signing_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        request_object_encryption_algs,
        request_object_encryption_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(
        request_object_encryption_encs,
        request_object_encryption_encs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(request_uris, request_uris, |values: &Vec<String>| opt_list(
        values
    ));
    assign!(
        token_endpoint_auth_signing_algs,
        token_endpoint_auth_signing_algs,
        |values: &Vec<String>| opt_list(values)
    );
    assign!(initiate_login_uri, initiate_login_uri, opt_string);
    active.updated_at = Set(Some(Timestamp::now().into()));
    active.update(txn).await.map_err(storage)?;
    Ok(())
}
