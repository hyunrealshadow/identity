use crate::database::timestamp::ToDb;
use std::collections::HashMap;

use identity_application::{
    error::AppError,
    setting::{SettingChanges, SettingSection, binding::SettingSecretChange},
};
use identity_domain::secret::{SecretOwner, SecretOwnerKind};
use jiff::Timestamp;
use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QuerySelect, Set,
    sea_query::{Alias, Expr, ExprTrait, OnConflict},
};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    database::entity::{
        setting,
        setting::{Column as SettingColumn, Entity as SettingEntity},
    },
    database::repository::secret::rows as secret_rows,
    settings::SettingRegistry,
};

/// Binds separate dotted keys beneath a section prefix from the database.
pub async fn read_section<T, C>(db: &C) -> Result<T, AppError>
where
    T: SettingSection,
    C: ConnectionTrait,
{
    let rows = SettingEntity::find()
        .filter(
            SettingColumn::Key
                .eq(T::PREFIX)
                .or(SettingColumn::Key.starts_with(format!("{}.", T::PREFIX))),
        )
        .all(db)
        .await
        .map_err(AppError::internal)?;
    let raw: HashMap<_, _> = rows.into_iter().map(|row| (row.key, row.value)).collect();
    let snapshot = SettingRegistry::default()
        .register::<T>()
        .resolve_snapshot(&raw)?;
    Ok(snapshot.section::<T>())
}

/// Writes every change in one statement, replacing stored values, then
/// stores and deletes the secrets the changed rows start and stop
/// referencing, owned by their rows.
///
/// Takes any connection, so the writes can join a larger transaction; one
/// that writes secrets must be one.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "write_settings"))]
pub async fn write_settings<C>(db: &C, changes: SettingChanges) -> Result<(), AppError>
where
    C: ConnectionTrait,
{
    let rows = changes
        .entries()
        .iter()
        .map(|(key, value)| {
            let oid = changes.row_oid(key).unwrap_or_else(Uuid::new_v4);
            (key.clone(), value.clone(), oid)
        })
        .collect::<Vec<_>>();
    let (_, secrets) = changes.into_parts();
    insert_rows(
        db,
        rows,
        OnConflict::column(SettingColumn::Key)
            .update_column(SettingColumn::Value)
            .value(SettingColumn::UpdatedAt, Expr::current_timestamp())
            .action_and_where(
                Expr::col((SettingEntity, SettingColumn::Value))
                    .ne(Expr::col((Alias::new("excluded"), SettingColumn::Value))),
            )
            .to_owned(),
    )
    .await?;
    write_secrets(db, secrets).await
}

async fn write_secrets<C>(db: &C, changes: Vec<SettingSecretChange>) -> Result<(), AppError>
where
    C: ConnectionTrait,
{
    let now = Timestamp::now();
    for change in changes {
        // The secrets belong to the row as stored, whatever oid the change
        // expected it to have.
        let row_oid = SettingEntity::find()
            .select_only()
            .column(SettingColumn::Oid)
            .filter(SettingColumn::Key.eq(change.key.as_str()))
            .into_tuple::<Uuid>()
            .one(db)
            .await
            .map_err(AppError::internal)?;
        if row_oid != Some(change.row_oid) {
            return Err(AppError::internal(std::io::Error::other(
                "setting secrets were sealed for another row",
            )));
        }
        let owner = SecretOwner::new(SecretOwnerKind::Setting, change.row_oid);
        for sealed in &change.stored {
            secret_rows::insert_for(db, owner, sealed.purpose, sealed, now)
                .await
                .map_err(AppError::internal)?;
        }
        for (purpose, reference) in change.detached {
            secret_rows::delete_detached(db, owner, purpose, reference)
                .await
                .map_err(AppError::internal)?;
        }
    }
    Ok(())
}

/// Stores each value whose key has no row yet, keeping every stored value.
///
/// One `INSERT ... ON CONFLICT (key) DO NOTHING`: concurrent callers race
/// safely on the unique key.
#[tracing::instrument(skip_all, name = "db.query", fields(db.system = "postgresql", db.operation = "insert_missing_settings"))]
pub async fn insert_missing_settings<C>(
    db: &C,
    values: impl IntoIterator<Item = (String, Value)>,
) -> Result<(), AppError>
where
    C: ConnectionTrait,
{
    insert_rows(
        db,
        values
            .into_iter()
            .map(|(key, value)| (key, value, Uuid::new_v4())),
        OnConflict::column(SettingColumn::Key)
            .do_nothing()
            .to_owned(),
    )
    .await
}

async fn insert_rows<C>(
    db: &C,
    values: impl IntoIterator<Item = (String, Value, Uuid)>,
    on_conflict: OnConflict,
) -> Result<(), AppError>
where
    C: ConnectionTrait,
{
    let now = Timestamp::now().to_db();
    let rows = values
        .into_iter()
        .map(|(key, value, oid)| setting::ActiveModel {
            oid: Set(oid),
            key: Set(key),
            value: Set(value),
            created_at: Set(now),
            updated_at: Set(None),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return Ok(());
    }

    SettingEntity::insert_many(rows)
        .on_conflict(on_conflict)
        .exec_without_returning(db)
        .await
        .map_err(AppError::internal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use identity_application::{install::settings::InstallationSettings, setting::SettingChanges};
    use jiff::Timestamp;
    use sea_orm::{DatabaseBackend, MockDatabase};
    use serde_json::json;
    use uuid::Uuid;

    use super::{read_section, write_settings};
    use crate::database::entity::setting;

    #[tokio::test]
    async fn reads_a_section_from_separate_dotted_keys() {
        let now = Timestamp::now();
        let row = |id, key: &str, value| setting::Model {
            id,
            oid: Uuid::new_v4(),
            key: key.to_owned(),
            value,
            created_at: now.into(),
            updated_at: None,
        };
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[
                row(1, "app.installation.initialized", json!(true)),
                row(2, "app.installation.initialized_at", json!(now)),
            ]])
            .into_connection();

        let installation = read_section::<InstallationSettings, _>(&db).await.unwrap();

        assert!(installation.initialized);
        assert_eq!(installation.initialized_at, Some(now));
        let sql = format!("{:?}", db.into_transaction_log()[0]);
        assert!(sql.contains("app.installation.%"), "{sql}");
    }

    #[tokio::test]
    async fn empty_changes_touch_nothing() {
        let db = MockDatabase::new(DatabaseBackend::Postgres).into_connection();

        write_settings(&db, SettingChanges::default())
            .await
            .unwrap();

        assert!(db.into_transaction_log().is_empty());
    }
}
