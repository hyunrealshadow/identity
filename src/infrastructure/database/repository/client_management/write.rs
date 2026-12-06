//! Client management writes.
//!
//! Each write re-checks management authority on authoritative rows, locks the
//! client row, compares its UUID version, protects built-in clients, permanently
//! withdraws issued artifacts when the client's authorization boundary really
//! changes, replaces the version and appends the semantic audit fact before
//! committing. Display text never participates in the boundary, so profile edits
//! do not invalidate grants.

use crate::database::timestamp::ToDb;
use identity_application::{
    authorization::ManagementAuthority,
    client::{
        AddClientCredentialTransaction, ClientCredentialRecord, ClientCredentialResult,
        ClientCredentialRevokeResult, ClientEntityKind, ClientManagementRepositoryError,
        ClientProtocolSettings, ClientRecord, ClientSecretResult, ClientStateTransaction,
        CreateClientSecretTransaction, CreateClientTransaction, IssuedClientSecret,
        RevokeClientCredentialTransaction, UpdateClientTransaction, derived_auth_methods,
        max_active_credentials,
    },
};
use identity_domain::{
    audit::{AuditAction, AuditRecord},
    authorization::ManagementScope,
    client::model::ClientOid,
    openid_connect::{
        GrantType, OpenIdConnectClientPlatform, OpenIdConnectClientSettings,
        OpenIdConnectCredentialData, OpenIdConnectCredentialOid, OpenIdConnectCredentialType,
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait,
    ModelTrait, PaginatorTrait, QueryFilter, QuerySelect, Set, TransactionTrait, sea_query::Expr,
};
use serde_json::{Value, from_value, json, to_value};
use uuid::Uuid;

use super::{
    advanced::write_advanced,
    read::{
        CredentialMetadataRow, PROTOCOL, credential_record, credential_record_from_metadata,
        find_record, select_credential_metadata,
    },
    support::{corrupt, storage},
};
use crate::database::{
    client_authorization_boundary::{ClientWithdrawal, apply_client_withdrawal, client_boundary},
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect,
        client_openid_connect::{Column as OpenIdConnectColumn, Entity as OpenIdConnectEntity},
        client_openid_connect_cors_origin,
        client_openid_connect_cors_origin::{
            Column as CorsOriginColumn, Entity as CorsOriginEntity,
        },
        client_openid_connect_credential,
        client_openid_connect_credential::{
            Column as CredentialColumn, Entity as CredentialEntity,
        },
        client_openid_connect_platform,
        client_openid_connect_platform::{Column as PlatformColumn, Entity as PlatformEntity},
        client_scope,
        scope::{Column as ScopeColumn, Entity as ScopeEntity},
    },
    repository::{
        localized,
        management_authority::{append_guarded_audit, recheck_authority},
        openid_connect::registration::cors_origins_for_client,
        openid_connect_credential::serialize_data,
        shared::encode_nonnullable_expiry,
    },
};

async fn begin(
    db: &DatabaseConnection,
    authority: &ManagementAuthority,
    required: ManagementScope,
) -> Result<DatabaseTransaction, ClientManagementRepositoryError> {
    let txn = db.begin().await.map_err(storage)?;
    recheck_authority(&txn, authority, required, None).await?;
    Ok(txn)
}

/// Lock one managed client for a write and enforce its optimistic lock.
async fn lock_client(
    txn: &DatabaseTransaction,
    oid: ClientOid,
    expected_version: Uuid,
) -> Result<client::Model, ClientManagementRepositoryError> {
    let model = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(oid))
        .filter(ClientColumn::Protocol.eq(PROTOCOL))
        .lock_exclusive()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(ClientManagementRepositoryError::NotFound(
            ClientEntityKind::Client,
        ))?;
    if model.built_in {
        return Err(ClientManagementRepositoryError::BuiltInProtected);
    }
    if model.version != expected_version {
        return Err(ClientManagementRepositoryError::VersionConflict {
            current_version: model.version,
        });
    }
    Ok(model)
}

/// Replace the version, withdraw issued artifacts when required, audit and
/// commit.
#[allow(clippy::too_many_arguments)]
async fn finish(
    txn: DatabaseTransaction,
    model: client::Model,
    withdrawal: ClientWithdrawal,
    action: AuditAction,
    authority: &ManagementAuthority,
) -> Result<(), ClientManagementRepositoryError> {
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
) -> Result<ClientRecord, ClientManagementRepositoryError> {
    find_record(db, oid).await?.ok_or_else(corrupt)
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
) -> Result<(), ClientManagementRepositoryError> {
    let now = Timestamp::now();
    let existing = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.eq(client_id))
        .one(txn)
        .await
        .map_err(storage)?;
    let mut stored = match &existing {
        Some(row) => from_value::<OpenIdConnectClientSettings>(row.settings.clone())
            .map_err(|_| corrupt())?,
        None => OpenIdConnectClientSettings::default(),
    };
    stored.require_pushed_authorization_requests = settings.require_pushed_authorization_requests;
    stored.skip_consent = settings.skip_consent;
    stored.cors_enabled = settings.cors_enabled;
    stored.allow_public_client_flow = settings.allow_public_client_flow;
    stored.oauth_version = settings.oauth_version;
    stored.include_scoped_claims_in_id_token = settings.include_scoped_claims_in_id_token;
    stored.include_scoped_claims_in_access_token = settings.include_scoped_claims_in_access_token;
    let stored_json = to_value(&stored).map_err(|_| corrupt())?;
    let response_types = if settings.grant_types.contains(&GrantType::AuthorizationCode) {
        json!(["code"])
    } else {
        json!([])
    };
    let post_logout = json!(settings.post_logout_redirect_uris);
    match existing {
        Some(row) => {
            let mut active: client_openid_connect::ActiveModel = row.into();
            active.grant_types = Set(Some(grant_types_json(&settings.grant_types)));
            active.response_types = Set(Some(response_types));
            active.post_logout_redirect_uris = Set(Some(post_logout));
            active.settings = Set(stored_json);
            active.updated_at = Set(Some(now.into()));
            active.update(txn).await.map_err(storage)?;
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
            .map_err(storage)?;
        }
    }

    PlatformEntity::delete_many()
        .filter(PlatformColumn::ClientId.eq(client_id))
        .exec(txn)
        .await
        .map_err(storage)?;
    let mut platforms = Vec::with_capacity(settings.platforms.len());
    for platform in &settings.platforms {
        client_openid_connect_platform::ActiveModel {
            client_id: Set(client_id),
            platform: Set(platform.platform.to_string()),
            redirect_uris: Set(Some(json!(platform.redirect_uris))),
            created_at: Set(now.into()),
            ..Default::default()
        }
        .insert(txn)
        .await
        .map_err(storage)?;
        platforms.push(OpenIdConnectClientPlatform {
            platform: platform.platform.clone(),
            redirect_uris: platform.redirect_uris.clone(),
        });
    }

    CorsOriginEntity::delete_many()
        .filter(CorsOriginColumn::ClientId.eq(client_id))
        .exec(txn)
        .await
        .map_err(storage)?;
    for origin in cors_origins_for_client(&stored, &platforms) {
        client_openid_connect_cors_origin::ActiveModel {
            client_id: Set(client_id),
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
async fn ensure_credential_capacity(
    txn: &DatabaseTransaction,
    client_id: i64,
    kind: &OpenIdConnectCredentialType,
) -> Result<(), ClientManagementRepositoryError> {
    let active = CredentialEntity::find()
        .select_only()
        .column(CredentialColumn::Id)
        .filter(CredentialColumn::ClientId.eq(client_id))
        .filter(CredentialColumn::Type.eq(kind.to_string()))
        .filter(CredentialColumn::RevokedAt.is_null())
        .filter(CredentialColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .count(txn)
        .await
        .map_err(storage)?;
    let max = max_active_credentials(kind);
    if usize::try_from(active).unwrap_or(usize::MAX) >= max {
        return Err(ClientManagementRepositoryError::CredentialLimitReached { max });
    }
    Ok(())
}

/// Re-derive the token endpoint methods from the client's usable credentials
/// and its public flow switch. Called inside every write that changes either,
/// so the stored methods never drift from what the client can actually prove.
async fn sync_auth_methods(
    txn: &DatabaseTransaction,
    client_id: i64,
) -> Result<(), ClientManagementRepositoryError> {
    let row = OpenIdConnectEntity::find()
        .filter(OpenIdConnectColumn::ClientId.eq(client_id))
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or_else(corrupt)?;
    let settings =
        from_value::<OpenIdConnectClientSettings>(row.settings.clone()).map_err(|_| corrupt())?;
    let usable: Vec<String> = CredentialEntity::find()
        .filter(CredentialColumn::ClientId.eq(client_id))
        .filter(CredentialColumn::RevokedAt.is_null())
        .filter(CredentialColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .select_only()
        .column(CredentialColumn::Type)
        .into_tuple()
        .all(txn)
        .await
        .map_err(storage)?;
    let has = |kind: OpenIdConnectCredentialType| usable.iter().any(|row| *row == kind.to_string());
    let methods = derived_auth_methods(
        has(OpenIdConnectCredentialType::ClientSecret),
        has(OpenIdConnectCredentialType::ClientPublicKey)
            || has(OpenIdConnectCredentialType::ClientJsonWebKeySet),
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
) -> Result<ClientRecord, ClientManagementRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = client::ActiveModel {
        oid: Set(command.client_oid),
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
        AuditRecord::success(AuditAction::ClientCreate, command.client_oid),
    )
    .await?;
    txn.commit().await.map_err(storage)?;
    reload(db, command.client_oid).await
}

/// Protocol scopes a new interactive client starts with: sign-in identity and
/// basic claims, plus `offline_access` when it may use refresh tokens. Machine
/// clients start with none. Administrators adjust the set on the scopes page.
fn default_protocol_scope_codes(settings: &ClientProtocolSettings) -> Vec<&'static str> {
    let grants = &settings.grant_types;
    let interactive =
        grants.contains(&GrantType::AuthorizationCode) || grants.contains(&GrantType::DeviceCode);
    if !interactive {
        return Vec::new();
    }
    let mut codes = vec!["openid", "profile", "email"];
    if grants.contains(&GrantType::RefreshToken) {
        codes.push("offline_access");
    }
    codes
}

async fn assign_default_protocol_scopes(
    txn: &DatabaseTransaction,
    client_id: i64,
    settings: &ClientProtocolSettings,
) -> Result<(), ClientManagementRepositoryError> {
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
) -> Result<ClientRecord, ClientManagementRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let before = client_boundary(&txn, model.id).await.map_err(storage)?;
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
            .ok_or_else(corrupt)?;
        write_advanced(&txn, row, advanced).await?;
    }
    let after = client_boundary(&txn, model.id).await.map_err(storage)?;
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
) -> Result<ClientRecord, ClientManagementRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsWrite).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    if model.enabled == enabled {
        txn.commit().await.map_err(storage)?;
        return reload(db, command.client_oid).await;
    }
    let mut active: client::ActiveModel = model.into();
    active.enabled = Set(enabled);
    let model = active.update(&txn).await.map_err(storage)?;
    // Disabling withdraws permanently; enabling never revives withdrawn
    // artifacts.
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
) -> Result<ClientOid, ClientManagementRepositoryError> {
    let txn = begin(db, &command.authority, ManagementScope::ClientsDelete).await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    // Protocol configuration, platforms, origins, credentials, scope
    // assignments, consents and issued artifacts are removed by cascade.
    let model_name = model.name.clone();
    model.delete(&txn).await.map_err(storage)?;
    append_guarded_audit(
        &txn,
        &command.authority,
        AuditRecord::success(AuditAction::ClientDelete, command.client_oid).label(model_name),
    )
    .await?;
    txn.commit().await.map_err(storage)?;
    Ok(command.client_oid)
}

/// Lock one credential of the client for revocation without loading secret payloads.
async fn lock_credential(
    txn: &DatabaseTransaction,
    client_id: i64,
    oid: OpenIdConnectCredentialOid,
) -> Result<CredentialMetadataRow, ClientManagementRepositoryError> {
    let credential = select_credential_metadata()
        .filter(CredentialColumn::Oid.eq(oid))
        .filter(CredentialColumn::ClientId.eq(client_id))
        .lock_exclusive()
        .into_model::<CredentialMetadataRow>()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(ClientManagementRepositoryError::NotFound(
            ClientEntityKind::Credential,
        ))?;
    if credential.revoked_at.is_some() {
        return Err(ClientManagementRepositoryError::CredentialRevoked);
    }
    Ok(credential)
}

async fn revoke(
    txn: &DatabaseTransaction,
    mut credential: CredentialMetadataRow,
) -> Result<ClientCredentialRecord, ClientManagementRepositoryError> {
    let now = Timestamp::now();
    CredentialEntity::update_many()
        .col_expr(CredentialColumn::RevokedAt, Expr::value(Some(now.to_db())))
        .col_expr(CredentialColumn::UpdatedAt, Expr::value(Some(now.to_db())))
        .filter(CredentialColumn::Id.eq(credential.id))
        .exec(txn)
        .await
        .map_err(storage)?;
    credential.revoked_at = Some(now.into());
    credential_record_from_metadata(credential)
}

pub(super) async fn create_secret(
    db: &DatabaseConnection,
    command: CreateClientSecretTransaction,
) -> Result<ClientSecretResult, ClientManagementRepositoryError> {
    let txn = begin(
        db,
        &command.authority,
        ManagementScope::ClientCredentialsWrite,
    )
    .await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let revoked = match command.replaces {
        Some(oid) => {
            let credential = lock_credential(&txn, model.id, oid).await?;
            if credential.r#type != OpenIdConnectCredentialType::ClientSecret.to_string() {
                return Err(ClientManagementRepositoryError::CredentialNotSecret);
            }
            Some(revoke(&txn, credential).await?)
        }
        None => None,
    };
    ensure_credential_capacity(&txn, model.id, &OpenIdConnectCredentialType::ClientSecret).await?;
    let now = Timestamp::now();
    let serialized = serialize_data(command.secret.data.clone());
    let credential = client_openid_connect_credential::ActiveModel {
        oid: Set(command.secret.credential_oid),
        client_id: Set(model.id),
        r#type: Set(serialized.type_),
        data: Set(serialized.data),
        hint: Set(serialized.hint),
        expires_at: Set((now
            + SignedDuration::from_hours(24 * i64::from(command.secret.lifetime_days)))
        .into()),
        revoked_at: Set(None),
        created_at: Set(now.into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(&txn)
    .await
    .map_err(storage)?;
    let credential = credential_record(credential)?;
    sync_auth_methods(&txn, model.id).await?;
    // An additional secret only widens how the client may authenticate.
    // Rotation also revokes the old secret, which withdraws what it obtained.
    finish(
        txn,
        model,
        if revoked.is_some() {
            ClientWithdrawal::All
        } else {
            ClientWithdrawal::None
        },
        if revoked.is_some() {
            AuditAction::ClientSecretRotate
        } else {
            AuditAction::ClientSecretCreate
        },
        &command.authority,
    )
    .await?;
    Ok(ClientSecretResult {
        client: reload(db, command.client_oid).await?,
        secret: IssuedClientSecret {
            credential,
            secret: command.secret.plaintext,
        },
        revoked,
    })
}

pub(super) async fn revoke_credential(
    db: &DatabaseConnection,
    command: RevokeClientCredentialTransaction,
) -> Result<ClientCredentialRevokeResult, ClientManagementRepositoryError> {
    let txn = begin(
        db,
        &command.authority,
        ManagementScope::ClientCredentialsRevoke,
    )
    .await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let credential = lock_credential(&txn, model.id, command.credential_oid).await?;
    let credential = revoke(&txn, credential).await?;
    sync_auth_methods(&txn, model.id).await?;
    finish(
        txn,
        model,
        ClientWithdrawal::All,
        AuditAction::ClientCredentialRevoke,
        &command.authority,
    )
    .await?;
    Ok(ClientCredentialRevokeResult {
        client: reload(db, command.client_oid).await?,
        credential,
    })
}

pub(super) async fn add_credential(
    db: &DatabaseConnection,
    command: AddClientCredentialTransaction,
) -> Result<ClientCredentialResult, ClientManagementRepositoryError> {
    let txn = begin(
        db,
        &command.authority,
        ManagementScope::ClientCredentialsWrite,
    )
    .await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let kind = match &command.data {
        OpenIdConnectCredentialData::ClientSecret { .. } => {
            OpenIdConnectCredentialType::ClientSecret
        }
        OpenIdConnectCredentialData::ClientPublicKey { .. } => {
            OpenIdConnectCredentialType::ClientPublicKey
        }
        OpenIdConnectCredentialData::ClientJsonWebKeySet { .. } => {
            OpenIdConnectCredentialType::ClientJsonWebKeySet
        }
    };
    ensure_credential_capacity(&txn, model.id, &kind).await?;
    let now = Timestamp::now();
    let serialized = serialize_data(command.data);
    let credential = client_openid_connect_credential::ActiveModel {
        oid: Set(command.credential_oid),
        client_id: Set(model.id),
        r#type: Set(serialized.type_),
        data: Set(serialized.data),
        hint: Set(command.hint.unwrap_or(serialized.hint)),
        expires_at: Set(encode_nonnullable_expiry(command.expires_at)),
        revoked_at: Set(None),
        created_at: Set(now.into()),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(&txn)
    .await
    .map_err(storage)?;
    let credential = credential_record(credential)?;
    sync_auth_methods(&txn, model.id).await?;
    // An additional key only widens how the client may authenticate.
    finish(
        txn,
        model,
        ClientWithdrawal::None,
        command.action,
        &command.authority,
    )
    .await?;
    Ok(ClientCredentialResult {
        client: reload(db, command.client_oid).await?,
        credential,
    })
}
