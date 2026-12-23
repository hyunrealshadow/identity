//! The email delivery settings as stored, with the secrets their row owns.

use std::collections::HashMap;

use identity_application::{
    email::settings::{EmailDeliverySettings, SMTP_AUTHENTICATION_KEY},
    error::AppError,
    setting::SettingSection,
};
use identity_domain::secret::{SealedSecret, SecretOwnerKind};
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, ExprTrait, JoinType, QueryFilter, QuerySelect,
};
use serde_json::Value;
use uuid::Uuid;

use crate::database::{
    entity::{
        secret::Entity as SecretEntity,
        setting::{Column as SettingColumn, Entity as SettingEntity},
    },
    repository::secret::rows as secret_rows,
};

/// Every stored key of the email delivery settings and the secrets owned by
/// the row that references them, read in one statement so a server and the
/// credentials stored with it are never mixed with older ones.
#[derive(Debug, Default)]
pub struct StoredEmailDelivery {
    pub values: HashMap<String, Value>,
    /// The `oid` of the authentication row, which owns the secrets.
    pub owner_oid: Option<Uuid>,
    pub secrets: Vec<SealedSecret>,
}

#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "load_email_delivery"))]
pub async fn load_email_delivery<C: ConnectionTrait>(
    db: &C,
) -> Result<StoredEmailDelivery, AppError> {
    let prefix = EmailDeliverySettings::PREFIX;
    let rows = SettingEntity::find()
        .filter(
            SettingColumn::Key
                .eq(prefix)
                .or(SettingColumn::Key.starts_with(format!("{prefix}."))),
        )
        .join(
            JoinType::LeftJoin,
            secret_rows::all_held_for::<SettingEntity>(
                SettingColumn::Oid,
                SecretOwnerKind::Setting,
            ),
        )
        .select_also(SecretEntity)
        .all(db)
        .await
        .map_err(AppError::internal)?;

    let mut stored = StoredEmailDelivery::default();
    for (row, secret) in rows {
        if row.key == SMTP_AUTHENTICATION_KEY {
            stored.owner_oid = Some(row.oid);
            if let Some(secret) = secret {
                match secret_rows::decode(secret) {
                    Ok(secret) => stored.secrets.push(secret),
                    // Left out, so the settings referencing it cannot be
                    // opened and are reported unavailable.
                    Err(error) => {
                        tracing::warn!(error = %error, "stored setting secret is malformed")
                    }
                }
            }
        }
        stored.values.insert(row.key, row.value);
    }
    Ok(stored)
}
