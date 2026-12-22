//! Dynamic client registration persistence (RFC 7591 / RFC 7592).

use super::openid_connect_row::openid_connect_row_of;
use std::collections::BTreeSet;

use identity_domain::{
    audit::{AuditAction, AuditActor, AuditRecord},
    authorization::catalog,
    client::{
        ClientCredentialData, ClientCredentialOid, ClientCredentialType, ClientEntityKind,
        ClientOid, ClientRepositoryError, OpenIdConnectClient, OpenIdConnectClientRegistration,
        RegistrationCredential, cors_origins_for_client,
    },
    oauth_grant::ClientAuthorizationType,
    protocol::API_RESOURCE,
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, Condition, DatabaseConnection, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, QueryTrait, Set, TransactionTrait,
};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use super::{
    codec::{encode_settings, serialize_credential_data},
    credential::{delete_client_credential_secrets, delete_credential_secrets, insert_credential},
    read::{find_enabled_by_oid, load_security_boundary},
};
use crate::database::{
    entity::{
        client,
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_authorization,
        client_authorization::{
            Column as ClientAuthorizationColumn, Entity as ClientAuthorizationEntity,
        },
        client_openid_connect,
        client_openid_connect::{
            Column as ClientOpenIdConnectColumn, Entity as OpenIdConnectClientEntity,
        },
        client_openid_connect_cors_origin,
        client_openid_connect_cors_origin::{
            Column as ClientOpenIdConnectCorsOriginColumn,
            Entity as ClientOpenIdConnectCorsOriginEntity,
        },
        client_openid_connect_credential::{
            Column as ClientOpenIdConnectCredentialColumn,
            Entity as ClientOpenIdConnectCredentialEntity,
        },
        client_openid_connect_platform,
        client_openid_connect_platform::{
            Column as ClientOpenIdConnectPlatformColumn,
            Entity as ClientOpenIdConnectPlatformEntity,
        },
        client_scope,
        resource::{Column as ResourceColumn, Entity as ResourceEntity},
        scope::{Column as ScopeColumn, Entity as ScopeEntity},
    },
    repository::audit,
    repository::localized,
    repository::secret::rows::SecretRowError,
    timestamp::{DbTimestamp, ToDb},
};

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> ClientRepositoryError {
    ClientRepositoryError::Storage(Box::new(error))
}

/// A secret row failure inside the registration transaction.
fn secret_storage(error: SecretRowError) -> DbErr {
    match error {
        SecretRowError::Storage(error) => error,
        error => DbErr::Custom(error.to_string()),
    }
}

fn optional_urls_to_json(value: Option<Vec<Url>>) -> Option<Value> {
    value.map(|urls| {
        Value::Array(
            urls.into_iter()
                .map(|url| Value::String(url.to_string()))
                .collect(),
        )
    })
}

fn optional_strings_to_json(value: Option<Vec<String>>) -> Option<Value> {
    value.map(|items| Value::Array(items.into_iter().map(Value::String).collect()))
}

fn redirect_uris_to_json(value: Vec<String>) -> Option<Value> {
    (!value.is_empty()).then(|| Value::Array(value.into_iter().map(Value::String).collect()))
}

fn optional_metadata_values_to_json<T: ToString>(value: Option<Vec<T>>) -> Option<Value> {
    optional_strings_to_json(
        value.map(|items| items.into_iter().map(|item| item.to_string()).collect()),
    )
}

pub(super) async fn persist_registration(
    db: &DatabaseConnection,
    registration: OpenIdConnectClientRegistration,
    update_auth: Option<(String, Option<ClientCredentialOid>)>,
) -> Result<ClientOid, ClientRepositoryError> {
    let client_oid = registration.client.oid;
    let raw_client_oid = client_oid.as_uuid();
    let now = Timestamp::now();
    let cors_origins =
        cors_origins_for_client(&registration.metadata.settings, &registration.platforms);

    db.transaction::<_, _, DbErr>(|txn| {
        Box::pin(async move {
            if update_auth.is_none()
                && registration
                    .assigned_scopes
                    .iter()
                    .any(|scope| catalog::is_management_scope_name(scope))
            {
                return Err(DbErr::Custom("registration_invalid_scope".into()));
            }
            let existing = if let Some((token, secret)) = &update_auth {
                let existing = ClientEntity::find()
                    .filter(ClientColumn::Oid.eq(raw_client_oid))
                    .lock_exclusive()
                    .one(txn)
                    .await?
                    .ok_or_else(|| DbErr::Custom("registration_invalid_token".into()))?;
                if existing.built_in {
                    return Err(DbErr::Custom("registration_invalid_token".into()));
                }
                let rows = ClientAuthorizationEntity::find()
                    .filter(ClientAuthorizationColumn::ClientId.eq(existing.id))
                    .filter(
                        ClientAuthorizationColumn::Type
                            .eq(ClientAuthorizationType::RegistrationAccessToken.to_string()),
                    )
                    .filter(ClientAuthorizationColumn::RevokedAt.is_null())
                    .filter(ClientAuthorizationColumn::ExpiresAt.gt(now.to_db()))
                    .all(txn)
                    .await?;
                let valid = rows.iter().any(|row| {
                    row.data
                        .get("token")
                        .and_then(Value::as_str)
                        .is_some_and(|stored| {
                            bool::from(ConstantTimeEq::ct_eq(stored.as_bytes(), token.as_bytes()))
                        })
                });
                if !valid {
                    return Err(DbErr::Custom("registration_invalid_token".into()));
                }
                // The secret the request proved it holds must still be active.
                if let Some(secret) = secret {
                    let active = ClientOpenIdConnectCredentialEntity::find()
                        .filter(ClientOpenIdConnectCredentialColumn::Oid.eq(secret.as_uuid()))
                        .filter(
                            ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                                .in_subquery(openid_connect_row_of(existing.id)),
                        )
                        .filter(
                            ClientOpenIdConnectCredentialColumn::Type
                                .eq(ClientCredentialType::ClientSecret.to_string()),
                        )
                        .filter(ClientOpenIdConnectCredentialColumn::RevokedAt.is_null())
                        .filter(ClientOpenIdConnectCredentialColumn::ExpiresAt.gt(now.to_db()))
                        .count(txn)
                        .await?;
                    if active == 0 {
                        return Err(DbErr::Custom("registration_invalid_secret".into()));
                    }
                }
                let metadata = OpenIdConnectClientEntity::find()
                    .filter(ClientOpenIdConnectColumn::ClientId.eq(existing.id))
                    .lock_exclusive()
                    .one(txn)
                    .await?
                    .ok_or_else(|| DbErr::Custom("registration_metadata_missing".into()))?;
                Some((existing, metadata))
            } else {
                None
            };
            let mut existing_credentials = if let Some((client_model, _)) = &existing {
                ClientOpenIdConnectCredentialEntity::find()
                    .filter(
                        ClientOpenIdConnectCredentialColumn::ClientOpenidConnectId
                            .in_subquery(openid_connect_row_of(client_model.id)),
                    )
                    .order_by_asc(ClientOpenIdConnectCredentialColumn::Id)
                    .all(txn)
                    .await?
            } else {
                Vec::new()
            };
            // Security settings before any of the update writes.
            let before = if let Some((client_model, _)) = &existing {
                Some(load_security_boundary(txn, client_model.id).await?)
            } else {
                None
            };
            let client_model = client::ActiveModel {
                id: existing
                    .as_ref()
                    .map(|(model, _)| Set(model.id))
                    .unwrap_or_default(),
                oid: Set(raw_client_oid),
                protocol: Set(registration.client.protocol.to_string()),
                name: Set(registration.client.name),
                // Registration never owns translations; managed edits survive updates.
                names: if existing.is_some() {
                    sea_orm::ActiveValue::NotSet
                } else {
                    Set(Some(localized::encode_text(&registration.client.names)))
                },
                description: Set(registration.client.description),
                descriptions: Default::default(),
                built_in: Set(registration.client.built_in),
                // Registration updates never change the enabled state.
                enabled: if existing.is_some() {
                    sea_orm::ActiveValue::NotSet
                } else {
                    Set(registration.client.enabled)
                },
                version: Set(Uuid::new_v4()),
                created_at: Set(registration.client.created_at.into()),
                updated_at: Set(registration.client.updated_at.map(Into::into)),
            };
            let client_model = if existing.is_some() {
                client_model.update(txn).await?
            } else {
                client_model.insert(txn).await?
            };

            let metadata = registration.metadata;
            let settings = encode_settings(&metadata.settings)
                .map_err(|error| DbErr::Custom(error.to_string()))?;
            let existing_metadata = existing.as_ref().map(|(_, metadata)| metadata);
            let metadata_model = client_openid_connect::ActiveModel {
                id: existing_metadata
                    .map(|metadata| Set(metadata.id))
                    .unwrap_or_default(),
                client_id: Set(client_model.id),
                post_logout_redirect_uris: Set(optional_urls_to_json(
                    metadata.post_logout_redirect_uris,
                )),
                frontchannel_logout_uri: Set(metadata
                    .frontchannel_logout_uri
                    .map(|value| value.to_string())),
                frontchannel_logout_session_required: Set(
                    metadata.frontchannel_logout_session_required
                ),
                backchannel_logout_uri: Set(metadata
                    .backchannel_logout_uri
                    .map(|value| value.to_string())),
                backchannel_logout_session_required: Set(
                    metadata.backchannel_logout_session_required
                ),
                response_types: Set(optional_strings_to_json(
                    metadata
                        .response_types
                        .map(|values| values.into_iter().map(|value| value.to_string()).collect()),
                )),
                grant_types: Set(optional_strings_to_json(metadata.grant_types.map(
                    |values| values.into_iter().map(|value| value.to_string()).collect(),
                ))),
                contacts: Set(optional_strings_to_json(metadata.contacts)),
                logo_uri: Set(metadata.logo_uri.map(|value| value.to_string())),
                client_uri: Set(metadata.client_uri.map(|value| value.to_string())),
                policy_uri: Set(metadata.policy_uri.map(|value| value.to_string())),
                tos_uri: Set(metadata.tos_uri.map(|value| value.to_string())),
                sector_identifier_uri: Set(metadata
                    .sector_identifier_uri
                    .map(|value| value.to_string())),
                subject_type: Set(metadata.subject_type.map(|value| value.to_string())),
                id_token_signed_response_algs: Set(optional_metadata_values_to_json(
                    metadata.id_token_signed_response_algs,
                )),
                id_token_encrypted_response_algs: Set(optional_metadata_values_to_json(
                    metadata.id_token_encrypted_response_algs,
                )),
                id_token_encrypted_response_encs: Set(optional_metadata_values_to_json(
                    metadata.id_token_encrypted_response_encs,
                )),
                userinfo_signed_response_algs: Set(optional_metadata_values_to_json(
                    metadata.userinfo_signed_response_algs,
                )),
                userinfo_encrypted_response_algs: Set(optional_metadata_values_to_json(
                    metadata.userinfo_encrypted_response_algs,
                )),
                userinfo_encrypted_response_encs: Set(optional_metadata_values_to_json(
                    metadata.userinfo_encrypted_response_encs,
                )),
                request_object_signing_algs: Set(optional_metadata_values_to_json(
                    metadata.request_object_signing_algs,
                )),
                request_object_encryption_algs: Set(optional_metadata_values_to_json(
                    metadata.request_object_encryption_algs,
                )),
                request_object_encryption_encs: Set(optional_metadata_values_to_json(
                    metadata.request_object_encryption_encs,
                )),
                token_endpoint_auth_methods: Set(optional_metadata_values_to_json(
                    metadata.token_endpoint_auth_methods,
                )),
                token_endpoint_auth_signing_algs: Set(optional_metadata_values_to_json(
                    metadata.token_endpoint_auth_signing_algs,
                )),
                default_max_age: Set(metadata.default_max_age),
                require_auth_time: Set(metadata.require_auth_time),
                default_acr_values: Set(optional_metadata_values_to_json(
                    metadata.default_acr_values,
                )),
                initiate_login_uri: Set(metadata.initiate_login_uri.map(|value| value.to_string())),
                request_uris: Set(optional_urls_to_json(metadata.request_uris)),
                settings: Set(settings),
                created_at: match existing_metadata {
                    Some(metadata) => Set(metadata.created_at),
                    None => Set(now.into()),
                },
                updated_at: match existing_metadata {
                    Some(_) => Set(Some(now.into())),
                    None => Set(None),
                },
            };
            let openid_connect_id = if existing_metadata.is_some() {
                metadata_model.update(txn).await?.id
            } else {
                metadata_model.insert(txn).await?.id
            };

            if existing.is_some() {
                ClientOpenIdConnectPlatformEntity::delete_many()
                    .filter(
                        ClientOpenIdConnectPlatformColumn::ClientOpenidConnectId
                            .eq(openid_connect_id),
                    )
                    .exec(txn)
                    .await?;
                ClientOpenIdConnectCorsOriginEntity::delete_many()
                    .filter(
                        ClientOpenIdConnectCorsOriginColumn::ClientOpenidConnectId
                            .eq(openid_connect_id),
                    )
                    .exec(txn)
                    .await?;
            }

            for platform in registration.platforms {
                client_openid_connect_platform::ActiveModel {
                    client_openid_connect_id: Set(openid_connect_id),
                    platform: Set(platform.platform.to_string()),
                    redirect_uris: Set(redirect_uris_to_json(platform.redirect_uris)),
                    created_at: Set(now.into()),
                    updated_at: Set(None),
                    ..Default::default()
                }
                .insert(txn)
                .await?;
            }

            if !cors_origins.is_empty() {
                ClientOpenIdConnectCorsOriginEntity::insert_many(cors_origins.into_iter().map(
                    |origin| client_openid_connect_cors_origin::ActiveModel {
                        client_openid_connect_id: Set(openid_connect_id),
                        origin: Set(origin),
                        created_at: Set(now.into()),
                        updated_at: Set(None),
                        ..Default::default()
                    },
                ))
                .exec(txn)
                .await?;
            }

            if existing.is_none() && !registration.assigned_scopes.is_empty() {
                let scope_models = ScopeEntity::find()
                    .filter(ScopeColumn::Code.is_in(registration.assigned_scopes.iter().cloned()))
                    .filter(ScopeColumn::Enabled.eq(true))
                    .filter(ScopeColumn::BuiltIn.eq(true))
                    .filter(
                        Condition::any().add(ScopeColumn::ResourceId.is_null()).add(
                            Condition::all()
                                .add(ScopeColumn::Code.is_in([
                                    "self.read",
                                    "self.write",
                                    "self.session.read",
                                    "self.session.revoke",
                                    "self.password.change",
                                ]))
                                .add(
                                    ScopeColumn::ResourceId.in_subquery(
                                        ResourceEntity::find()
                                            .select_only()
                                            .column(ResourceColumn::Id)
                                            .filter(ResourceColumn::Uri.eq(API_RESOURCE))
                                            .into_query(),
                                    ),
                                ),
                        ),
                    )
                    .all(txn)
                    .await?;
                let expected = registration
                    .assigned_scopes
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len();
                if scope_models.len() != expected {
                    return Err(DbErr::Custom("registration_invalid_scope".into()));
                }
                for scope_model in scope_models {
                    client_scope::ActiveModel {
                        client_id: Set(client_model.id),
                        scope_id: Set(scope_model.id),
                        created_at: Set(now.into()),
                        ..Default::default()
                    }
                    .insert(txn)
                    .await?;
                }
            }

            for credential in registration.credentials {
                let credential = match credential {
                    // Only an active secret is kept by naming it.
                    RegistrationCredential::Keep(oid) => {
                        let position = existing_credentials
                            .iter()
                            .position(|row| {
                                row.oid == oid.as_uuid()
                                    && row.r#type == ClientCredentialType::ClientSecret.to_string()
                                    && row.revoked_at.is_none()
                                    && row.expires_at.instant() > now
                            })
                            .ok_or_else(|| DbErr::Custom("registration_invalid_secret".into()))?;
                        existing_credentials.remove(position);
                        continue;
                    }
                    RegistrationCredential::New(credential) => *credential,
                };
                let expires_at = match &credential.data {
                    ClientCredentialData::ClientSecret { .. } => {
                        (now + SignedDuration::from_hours(24 * 365)).into()
                    }
                    ClientCredentialData::ClientPublicKey { .. } => DbTimestamp::NEVER,
                    ClientCredentialData::ClientJsonWebKeySet { expires_at, .. } => {
                        (*expires_at).into()
                    }
                };

                // A stored key equal to the new one is kept: credential identity
                // and expiry are part of the authority boundary. A new secret
                // never equals a stored one.
                if !matches!(credential.data, ClientCredentialData::ClientSecret { .. }) {
                    let serialized = serialize_credential_data(&credential.data);
                    if let Some(position) = existing_credentials.iter().position(|row| {
                        row.r#type == serialized.type_ && row.data == serialized.data
                    }) {
                        existing_credentials.remove(position);
                        continue;
                    }
                }

                insert_credential(txn, openid_connect_id, &credential, expires_at, now)
                    .await
                    .map_err(secret_storage)?;
            }
            if !existing_credentials.is_empty() {
                let (removed_ids, removed_oids): (Vec<_>, Vec<_>) = existing_credentials
                    .into_iter()
                    .map(|credential| (credential.id, credential.oid))
                    .unzip();
                ClientOpenIdConnectCredentialEntity::delete_many()
                    .filter(ClientOpenIdConnectCredentialColumn::Id.is_in(removed_ids))
                    .exec(txn)
                    .await?;
                delete_credential_secrets(txn, &removed_oids)
                    .await
                    .map_err(secret_storage)?;
            }

            // The registration control-plane token belongs to the update endpoint itself.
            if update_auth.is_none() {
                let registration_access_token = registration.registration_access_token;
                client_authorization::ActiveModel {
                    oid: Set(Uuid::new_v4()),
                    client_id: Set(client_model.id),
                    r#type: Set(ClientAuthorizationType::RegistrationAccessToken.to_string()),
                    data: Set(json!({ "token": registration_access_token })),
                    expires_at: Set((now + SignedDuration::from_hours(24 * 365)).into()),
                    completed_at: Set(None),
                    revoked_at: Set(None),
                    expired: Set(false),
                    created_at: Set(now.into()),
                    updated_at: Set(None),
                    ..Default::default()
                }
                .insert(txn)
                .await?;
            }

            if let (Some(before), Some((target, _))) = (before, existing.as_ref()) {
                let after = load_security_boundary(txn, target.id).await?;
                let withdrawal = before.withdrawal_for(&after);
                crate::database::repository::oauth_grant::withdrawal::apply_client_withdrawal(
                    txn, target.id, withdrawal,
                )
                .await?;
            }
            let record = if update_auth.is_some() {
                AuditRecord::success(AuditAction::ClientRegistrationUpdate, raw_client_oid)
                    .default_actor(AuditActor::client(raw_client_oid))
            } else {
                AuditRecord::success(AuditAction::ClientRegister, raw_client_oid)
            };
            audit::record(txn, record.client(raw_client_oid)).await?;
            Ok(())
        })
    })
    .await
    .map_err(|error| {
        if error.to_string().contains("registration_invalid_token") {
            return ClientRepositoryError::NotFound(ClientEntityKind::Client);
        }
        if error.to_string().contains("registration_invalid_scope") {
            return ClientRepositoryError::InvalidMetadataValue {
                field: "scope",
                value: String::new(),
            };
        }
        if error.to_string().contains("registration_invalid_secret") {
            return ClientRepositoryError::InvalidMetadataValue {
                field: "client_secret",
                value: String::new(),
            };
        }
        if error.to_string().contains("registration_metadata_missing") {
            return ClientRepositoryError::MissingMetadata(client_oid);
        }
        ClientRepositoryError::Storage(Box::new(DbErr::Custom(error.to_string())))
    })?;

    Ok(client_oid)
}

pub(super) async fn find_by_registration_access_token(
    db: &DatabaseConnection,
    client_oid: ClientOid,
    token: &str,
) -> Result<Option<OpenIdConnectClient>, ClientRepositoryError> {
    let Some(client_model) = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .filter(ClientColumn::Enabled.eq(true))
        .one(db)
        .await
        .map_err(storage)?
    else {
        return Ok(None);
    };

    let auth_rows = ClientAuthorizationEntity::find()
        .filter(ClientAuthorizationColumn::ClientId.eq(client_model.id))
        .filter(
            ClientAuthorizationColumn::Type
                .eq(ClientAuthorizationType::RegistrationAccessToken.to_string()),
        )
        .filter(ClientAuthorizationColumn::RevokedAt.is_null())
        .filter(ClientAuthorizationColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .all(db)
        .await
        .map_err(storage)?;

    let valid = auth_rows.into_iter().any(|row| {
        row.data
            .get("token")
            .and_then(|value| value.as_str())
            .is_some_and(|stored| {
                bool::from(ConstantTimeEq::ct_eq(stored.as_bytes(), token.as_bytes()))
            })
    });

    if valid {
        find_enabled_by_oid(db, client_oid).await
    } else {
        Ok(None)
    }
}

pub(super) async fn delete_registration_by_oid(
    db: &DatabaseConnection,
    client_oid: ClientOid,
) -> Result<(), ClientRepositoryError> {
    let Some(client_model) = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .one(db)
        .await
        .map_err(storage)?
    else {
        return Err(ClientRepositoryError::NotFound(ClientEntityKind::Client));
    };

    if client_model.built_in {
        return Err(ClientRepositoryError::BuiltInProtected);
    }
    let txn = db.begin().await.map_err(storage)?;
    delete_client_credential_secrets(&txn, client_model.id)
        .await
        .map_err(storage)?;
    let result = ClientEntity::delete_many()
        .filter(ClientColumn::Id.eq(client_model.id))
        .filter(ClientColumn::BuiltIn.eq(false))
        .exec(&txn)
        .await
        .map_err(storage)?;

    if result.rows_affected == 0 {
        return Err(ClientRepositoryError::BuiltInProtected);
    }

    let raw_client_oid = client_oid.as_uuid();
    audit::record(
        &txn,
        AuditRecord::success(AuditAction::ClientRegistrationDelete, raw_client_oid)
            .label(client_model.name.clone())
            .client(raw_client_oid)
            .default_actor(AuditActor::client(raw_client_oid)),
    )
    .await
    .map_err(storage)?;
    txn.commit().await.map_err(storage)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use identity_domain::client::{
        Client, ClientCredentialOid, ClientEntityKind, ClientOid, ClientProtocol, ClientRepository,
        ClientRepositoryError, OpenIdConnectClientMetadata, OpenIdConnectClientRegistration,
        RegistrationCredential,
    };
    use jiff::{SignedDuration, Timestamp};
    use sea_orm::{DatabaseBackend, MockDatabase, MockExecResult, Value};
    use serde_json::json;
    use uuid::Uuid;

    use super::super::PgClientRepository;
    use crate::database::entity::{
        client, client_authorization, client_openid_connect, client_openid_connect_credential,
        client_openid_connect_platform,
    };

    fn registration(oid: ClientOid) -> OpenIdConnectClientRegistration {
        OpenIdConnectClientRegistration {
            client: Client {
                oid,
                protocol: ClientProtocol::OpenIdConnect,
                name: "Updated".into(),
                names: vec![],
                descriptions: vec![],
                description: None,
                built_in: false,
                enabled: true,
                version: Uuid::nil(),
                created_at: Timestamp::now(),
                updated_at: Some(Timestamp::now()),
            },
            metadata: OpenIdConnectClientMetadata::default(),
            platforms: vec![],
            assigned_scopes: vec![],
            credentials: vec![],
            registration_access_token: "rat".into(),
        }
    }

    fn client_row(oid: Uuid) -> client::Model {
        client::Model {
            version: Uuid::new_v4(),
            id: 1,
            oid,
            protocol: "openid_connect".into(),
            name: "Old".into(),
            names: None,
            description: None,
            descriptions: None,
            built_in: false,
            enabled: true,
            created_at: Timestamp::now().into(),
            updated_at: None,
        }
    }

    fn metadata_row() -> client_openid_connect::Model {
        client_openid_connect::Model {
            id: 1,
            client_id: 1,
            post_logout_redirect_uris: None,
            frontchannel_logout_uri: Some("https://rp.example.com/frontchannel_logout".to_owned()),
            frontchannel_logout_session_required: Some(true),
            backchannel_logout_uri: Some("https://rp.example.com/backchannel_logout".to_owned()),
            backchannel_logout_session_required: Some(true),
            response_types: None,
            grant_types: None,
            contacts: None,
            logo_uri: None,
            client_uri: None,
            policy_uri: None,
            tos_uri: None,
            sector_identifier_uri: None,
            subject_type: None,
            id_token_signed_response_algs: Some(json!(["RS256", "ES256"])),
            id_token_encrypted_response_algs: None,
            id_token_encrypted_response_encs: None,
            userinfo_signed_response_algs: None,
            userinfo_encrypted_response_algs: None,
            userinfo_encrypted_response_encs: None,
            request_object_signing_algs: None,
            request_object_encryption_algs: None,
            request_object_encryption_encs: None,
            token_endpoint_auth_methods: Some(json!(["client_secret_basic", "none"])),
            token_endpoint_auth_signing_algs: None,
            default_max_age: None,
            require_auth_time: None,
            default_acr_values: None,
            initiate_login_uri: None,
            request_uris: None,
            settings: json!({}),
            created_at: Timestamp::now().into(),
            updated_at: None,
        }
    }

    fn credential_row(oid: Uuid) -> client_openid_connect_credential::Model {
        client_openid_connect_credential::Model {
            id: 1,
            oid,
            client_openid_connect_id: 1,
            r#type: "client_secret".into(),
            data: json!({"secret": {"secret_ref": Uuid::new_v4()}}),
            hint: "••••cret".into(),
            expires_at: (Timestamp::now() + SignedDuration::from_hours(24 * 30)).into(),
            revoked_at: None,
            created_at: Timestamp::now().into(),
            updated_at: None,
        }
    }

    fn auth_row() -> client_authorization::Model {
        client_authorization::Model {
            id: 1,
            oid: Uuid::new_v4(),
            client_id: 1,
            r#type: "registration_access_token".into(),
            data: json!({"token": "rat"}),
            expires_at: (Timestamp::now() + SignedDuration::from_hours(24)).into(),
            completed_at: None,
            revoked_at: None,
            expired: false,
            created_at: Timestamp::now().into(),
            updated_at: None,
        }
    }

    #[tokio::test]
    async fn update_rechecks_token_and_secret_before_mutation() {
        let oid = ClientOid::generate();
        // The named secret is no longer active when the update commits.
        for (token, secret) in [
            ("wrong", None),
            ("rat", Some(ClientCredentialOid::generate())),
        ] {
            let db = MockDatabase::new(DatabaseBackend::Postgres)
                .append_query_results([vec![client_row(oid.as_uuid())]])
                .append_query_results([vec![auth_row()]])
                .append_query_results([vec![BTreeMap::from([(
                    "num_items".to_owned(),
                    Value::BigInt(Some(0)),
                )])]])
                .into_connection();
            let repo = PgClientRepository::new(db.clone());
            let error = repo
                .update_registration(registration(oid), token, secret)
                .await
                .unwrap_err();
            if token == "wrong" {
                assert!(matches!(
                    error,
                    ClientRepositoryError::NotFound(ClientEntityKind::Client)
                ));
            } else {
                assert!(matches!(
                    error,
                    ClientRepositoryError::InvalidMetadataValue {
                        field: "client_secret",
                        ..
                    }
                ));
            }
            let log = format!("{:?}", db.into_transaction_log());
            assert!(log.contains("FOR UPDATE"), "{log}");
            assert!(log.contains("ROLLBACK"), "{log}");
            assert!(!log.contains("DELETE"), "{log}");
        }
    }

    #[tokio::test]
    async fn update_replaces_metadata_in_one_transaction_without_deleting_grants() {
        let oid = ClientOid::generate();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([vec![client_row(oid.as_uuid())]])
            .append_query_results([vec![auth_row()]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([Vec::<client_openid_connect_credential::Model>::new()])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([Vec::<client_openid_connect_platform::Model>::new()])
            .append_query_results([Vec::<BTreeMap<String, Value>>::new()])
            .append_query_results([vec![client_row(oid.as_uuid())]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([Vec::<client_openid_connect_platform::Model>::new()])
            .append_query_results([Vec::<BTreeMap<String, Value>>::new()])
            .append_exec_results((0..6).map(|_| MockExecResult {
                last_insert_id: 1,
                rows_affected: 1,
            }))
            .into_connection();
        let repo = PgClientRepository::new(db.clone());
        repo.update_registration(registration(oid), "rat", None)
            .await
            .unwrap();
        let log = format!("{:?}", db.into_transaction_log());
        assert!(log.contains("COMMIT"), "{log}");
        assert!(log.contains(r#"UPDATE \"client\""#), "{log}");
        assert!(!log.contains(r#"DELETE FROM \"client\""#), "{log}");
        assert!(
            !log.contains(r#"DELETE FROM \"client_authorization\""#),
            "{log}"
        );
        assert!(
            !log.contains(r#"INSERT INTO \"client_authorization\""#),
            "{log}"
        );
    }

    #[tokio::test]
    async fn metadata_only_update_preserves_the_same_client_secret_identity() {
        let oid = ClientOid::generate();
        let credential_oid = Uuid::new_v4();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([vec![client_row(oid.as_uuid())]])
            .append_query_results([vec![auth_row()]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([vec![credential_row(credential_oid)]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([Vec::<client_openid_connect_platform::Model>::new()])
            .append_query_results([vec![BTreeMap::from([(
                "oid".to_owned(),
                Value::from(credential_oid),
            )])]])
            .append_query_results([vec![client_row(oid.as_uuid())]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([vec![metadata_row()]])
            .append_query_results([Vec::<client_openid_connect_platform::Model>::new()])
            .append_query_results([vec![BTreeMap::from([(
                "oid".to_owned(),
                Value::from(credential_oid),
            )])]])
            .append_exec_results((0..6).map(|_| MockExecResult {
                last_insert_id: 1,
                rows_affected: 1,
            }))
            .into_connection();
        let repo = PgClientRepository::new(db.clone());
        let mut registration = registration(oid);
        registration.credentials = vec![RegistrationCredential::Keep(
            ClientCredentialOid::from_uuid(credential_oid),
        )];

        repo.update_registration(registration, "rat", None)
            .await
            .unwrap();

        let log = format!("{:?}", db.into_transaction_log());
        assert!(log.contains("COMMIT"), "{log}");
        assert!(
            !log.contains(r#"UPDATE \"client_openid_connect_credential\""#),
            "{log}"
        );
        assert!(
            !log.contains(r#"INSERT INTO \"client_openid_connect_credential\""#),
            "{log}"
        );
        assert!(
            !log.contains(r#"DELETE FROM \"client_openid_connect_credential\""#),
            "{log}"
        );
        assert!(!log.contains("_authority_withdrawn"), "{log}");
        assert!(
            log.contains(r#"UPDATE \"client\" SET"#) && log.contains(r#"\"version\" ="#),
            "{log}"
        );
    }
}
