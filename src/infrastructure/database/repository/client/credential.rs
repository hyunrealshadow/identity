use super::openid_connect_row::{openid_connect_row_id, openid_connect_row_of};
use identity_domain::{
    audit::{AuditAction, AuditActor, AuditFailureReason, AuditRecord},
    authorization::ManagementScope,
    client::{
        AddClientCredentialTransaction, ClientCredentialData, ClientCredentialOid,
        ClientCredentialRecord, ClientCredentialResult, ClientCredentialRevokeResult,
        ClientCredentialSummary, ClientCredentialType, ClientEntityKind, ClientOid,
        ClientRepositoryError, ClientSecretResult, ClientWithdrawal, CreateClientSecretTransaction,
        IssuedClientSecret, RevokeClientCredentialTransaction,
    },
};
use jiff::{SignedDuration, Timestamp};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    EntityTrait, FromQueryResult, QueryFilter, QueryOrder, QuerySelect, Set, sea_query::Expr,
};
use uuid::Uuid;

use super::{
    codec::{
        credential_record_from_model, credential_summary_from_model, credential_summary_from_row,
        serialize_credential_data,
    },
    read::find_record,
    write::{
        begin, ensure_credential_capacity, finish as finish_client_write, lock_client,
        sync_auth_methods,
    },
};
use crate::database::{
    entity::{
        client::{Column as ClientColumn, Entity as ClientEntity},
        client_openid_connect_credential,
        client_openid_connect_credential::Column as CredentialColumn,
    },
    repository::audit,
    repository::shared::encode_nonnullable_expiry,
    timestamp::{DbTimestamp, ToDb},
};

fn storage(error: impl std::error::Error + Send + Sync + 'static) -> ClientRepositoryError {
    ClientRepositoryError::Storage(Box::new(error))
}

#[derive(FromQueryResult)]
pub(super) struct CredentialMetadataRow {
    pub(super) id: i64,
    pub(super) oid: Uuid,
    pub(super) r#type: String,
    pub(super) hint: String,
    pub(super) expires_at: DbTimestamp,
    pub(super) revoked_at: Option<DbTimestamp>,
    pub(super) created_at: DbTimestamp,
    pub(super) updated_at: Option<DbTimestamp>,
}

pub(super) fn select_credential_metadata()
-> sea_orm::Select<client_openid_connect_credential::Entity> {
    client_openid_connect_credential::Entity::find()
        .select_only()
        .columns([
            CredentialColumn::Id,
            CredentialColumn::Oid,
            CredentialColumn::Type,
            CredentialColumn::Hint,
            CredentialColumn::ExpiresAt,
            CredentialColumn::RevokedAt,
            CredentialColumn::CreatedAt,
            CredentialColumn::UpdatedAt,
        ])
}

pub(super) async fn find_active_by_client_oid_and_type(
    db: &DatabaseConnection,
    client_oid: ClientOid,
    kind: ClientCredentialType,
) -> Result<Vec<ClientCredentialRecord>, ClientRepositoryError> {
    let rows = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .inner_join(client_openid_connect_credential::Entity)
        .filter(CredentialColumn::Type.eq(kind.to_string()))
        .filter(CredentialColumn::RevokedAt.is_null())
        .filter(CredentialColumn::ExpiresAt.gt(Timestamp::now().to_db()))
        .order_by_desc(CredentialColumn::CreatedAt)
        .select_only()
        .columns([
            CredentialColumn::Id,
            CredentialColumn::Oid,
            CredentialColumn::ClientOpenidConnectId,
            CredentialColumn::Type,
            CredentialColumn::Data,
            CredentialColumn::Hint,
            CredentialColumn::ExpiresAt,
            CredentialColumn::RevokedAt,
            CredentialColumn::CreatedAt,
            CredentialColumn::UpdatedAt,
        ])
        .into_model::<client_openid_connect_credential::Model>()
        .all(db)
        .await
        .map_err(storage)?;

    rows.into_iter()
        .map(|model| credential_record_from_model(client_oid, model))
        .collect()
}

pub(super) async fn record_authentication_failure(
    db: &DatabaseConnection,
    client_oid: ClientOid,
) -> Result<(), ClientRepositoryError> {
    audit::record_standalone(
        db,
        AuditRecord::failure(
            AuditAction::ClientAuthenticate,
            AuditFailureReason::InvalidCredential,
            client_oid.as_uuid(),
        )
        .actor(AuditActor::anonymous())
        .client(client_oid.as_uuid()),
    )
    .await
    .map_err(storage)
}

pub(super) async fn list_summaries_by_client_id<C: ConnectionTrait>(
    db: &C,
    client_oid: ClientOid,
    client_id: i64,
) -> Result<Vec<ClientCredentialSummary>, ClientRepositoryError> {
    select_credential_metadata()
        .filter(
            CredentialColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)),
        )
        .filter(CredentialColumn::RevokedAt.is_null())
        .order_by_desc(CredentialColumn::CreatedAt)
        .order_by_desc(CredentialColumn::Id)
        .into_model::<CredentialMetadataRow>()
        .all(db)
        .await
        .map_err(storage)?
        .into_iter()
        .map(|row| credential_summary_from_row(client_oid, row))
        .collect()
}

pub(super) async fn list_summaries(
    db: &DatabaseConnection,
    client_oid: ClientOid,
) -> Result<Vec<ClientCredentialSummary>, ClientRepositoryError> {
    let Some(client_id) = ClientEntity::find()
        .filter(ClientColumn::Oid.eq(client_oid.as_uuid()))
        .filter(ClientColumn::Protocol.eq("openid_connect"))
        .select_only()
        .column(ClientColumn::Id)
        .into_tuple::<i64>()
        .one(db)
        .await
        .map_err(storage)?
    else {
        return Ok(Vec::new());
    };
    list_summaries_by_client_id(db, client_oid, client_id).await
}

async fn lock_credential(
    txn: &DatabaseTransaction,
    client_id: i64,
    oid: ClientCredentialOid,
) -> Result<CredentialMetadataRow, ClientRepositoryError> {
    let credential = select_credential_metadata()
        .filter(CredentialColumn::Oid.eq(oid.as_uuid()))
        .filter(
            CredentialColumn::ClientOpenidConnectId.in_subquery(openid_connect_row_of(client_id)),
        )
        .lock_exclusive()
        .into_model::<CredentialMetadataRow>()
        .one(txn)
        .await
        .map_err(storage)?
        .ok_or(ClientRepositoryError::NotFound(
            ClientEntityKind::Credential,
        ))?;
    if credential.revoked_at.is_some() {
        return Err(ClientRepositoryError::CredentialRevoked);
    }
    Ok(credential)
}

async fn revoke_row(
    txn: &DatabaseTransaction,
    client_oid: ClientOid,
    mut credential: CredentialMetadataRow,
) -> Result<ClientCredentialSummary, ClientRepositoryError> {
    let now = Timestamp::now();
    client_openid_connect_credential::Entity::update_many()
        .col_expr(CredentialColumn::RevokedAt, Expr::value(Some(now.to_db())))
        .col_expr(CredentialColumn::UpdatedAt, Expr::value(Some(now.to_db())))
        .filter(CredentialColumn::Id.eq(credential.id))
        .exec(txn)
        .await
        .map_err(storage)?;
    credential.revoked_at = Some(now.into());
    credential.updated_at = Some(now.into());
    credential_summary_from_row(client_oid, credential)
}

pub(super) async fn create_secret(
    db: &DatabaseConnection,
    command: CreateClientSecretTransaction,
) -> Result<ClientSecretResult, ClientRepositoryError> {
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
            if credential.r#type != ClientCredentialType::ClientSecret.to_string() {
                return Err(ClientRepositoryError::CredentialNotSecret);
            }
            Some(revoke_row(&txn, command.client_oid, credential).await?)
        }
        None => None,
    };
    ensure_credential_capacity(&txn, model.id, &ClientCredentialType::ClientSecret).await?;
    let openid_connect_id = openid_connect_row_id(&txn, model.id)
        .await
        .map_err(storage)?;
    let now = Timestamp::now();
    let serialized = serialize_credential_data(command.secret.data.clone());
    let credential = client_openid_connect_credential::ActiveModel {
        oid: Set(command.secret.credential_oid.as_uuid()),
        client_openid_connect_id: Set(openid_connect_id),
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
    let credential = credential_summary_from_model(command.client_oid, credential)?;
    sync_auth_methods(&txn, model.id).await?;
    finish_client_write(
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
        client: find_record(db, command.client_oid)
            .await?
            .ok_or(ClientRepositoryError::CorruptRecord)?,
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
) -> Result<ClientCredentialRevokeResult, ClientRepositoryError> {
    let txn = begin(
        db,
        &command.authority,
        ManagementScope::ClientCredentialsRevoke,
    )
    .await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let credential = lock_credential(&txn, model.id, command.credential_oid).await?;
    let credential = revoke_row(&txn, command.client_oid, credential).await?;
    sync_auth_methods(&txn, model.id).await?;
    finish_client_write(
        txn,
        model,
        ClientWithdrawal::All,
        AuditAction::ClientCredentialRevoke,
        &command.authority,
    )
    .await?;
    Ok(ClientCredentialRevokeResult {
        client: find_record(db, command.client_oid)
            .await?
            .ok_or(ClientRepositoryError::CorruptRecord)?,
        credential,
    })
}

pub(super) async fn add_credential(
    db: &DatabaseConnection,
    command: AddClientCredentialTransaction,
) -> Result<ClientCredentialResult, ClientRepositoryError> {
    let txn = begin(
        db,
        &command.authority,
        ManagementScope::ClientCredentialsWrite,
    )
    .await?;
    let model = lock_client(&txn, command.client_oid, command.expected_version).await?;
    let kind = match &command.data {
        ClientCredentialData::ClientSecret { .. } => ClientCredentialType::ClientSecret,
        ClientCredentialData::ClientPublicKey { .. } => ClientCredentialType::ClientPublicKey,
        ClientCredentialData::ClientJsonWebKeySet { .. } => {
            ClientCredentialType::ClientJsonWebKeySet
        }
    };
    ensure_credential_capacity(&txn, model.id, &kind).await?;
    let openid_connect_id = openid_connect_row_id(&txn, model.id)
        .await
        .map_err(storage)?;
    let now = Timestamp::now();
    let serialized = serialize_credential_data(command.data);
    let credential = client_openid_connect_credential::ActiveModel {
        oid: Set(command.credential_oid.as_uuid()),
        client_openid_connect_id: Set(openid_connect_id),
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
    let credential = credential_summary_from_model(command.client_oid, credential)?;
    sync_auth_methods(&txn, model.id).await?;
    finish_client_write(
        txn,
        model,
        ClientWithdrawal::None,
        command.action,
        &command.authority,
    )
    .await?;
    Ok(ClientCredentialResult {
        client: find_record(db, command.client_oid)
            .await?
            .ok_or(ClientRepositoryError::CorruptRecord)?,
        credential,
    })
}

#[cfg(test)]
mod tests {
    use identity_domain::client::{ClientCredentialOid, ClientCredentialType, ClientOid};
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase, Value};
    use std::collections::BTreeMap;
    use uuid::Uuid;

    use super::list_summaries_by_client_id;
    use crate::database::timestamp::ToDb;

    #[tokio::test]
    async fn list_summaries_projects_metadata_without_fetching_secret_data() {
        let now = Timestamp::now();
        let client_oid = ClientOid::generate();
        let oid = Uuid::new_v4();
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[BTreeMap::from([
                ("id", Value::from(1_i64)),
                ("oid", Value::from(oid)),
                ("type", Value::from("client_secret")),
                ("hint", Value::from("••••abcd")),
                ("expires_at", Value::from(now.to_db())),
                ("revoked_at", Value::ChronoDateTimeUtc(None)),
                ("created_at", Value::from(now.to_db())),
                ("updated_at", Value::ChronoDateTimeUtc(None)),
            ])]])
            .into_connection();

        let summaries = list_summaries_by_client_id(&db, client_oid, 42)
            .await
            .unwrap();

        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].oid, ClientCredentialOid::from_uuid(oid));
        assert_eq!(summaries[0].client_oid, client_oid);
        assert_eq!(summaries[0].kind, ClientCredentialType::ClientSecret);
        assert_eq!(summaries[0].hint, "abcd");

        let log = db.into_transaction_log();
        let sql = format!("{:?}", log[0]);
        assert!(!sql.contains(r#"\"data\""#), "{sql}");
    }
}
