use std::collections::BTreeMap;

use identity_domain::openid_connect::scope_catalog::{
    ScopeCatalogError, ScopeCatalogRepository, ScopeDescription,
};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    QueryTrait,
};
use serde_json::Value as JsonValue;

use super::localized;
use crate::database::entity::{resource, scope};

pub struct ScopeCatalogRepositoryImpl {
    db: DatabaseConnection,
}

impl ScopeCatalogRepositoryImpl {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn storage(error: sea_orm::DbErr) -> ScopeCatalogError {
    ScopeCatalogError(error.to_string())
}

fn text_map(value: JsonValue) -> Result<BTreeMap<String, String>, ScopeCatalogError> {
    localized::decode_text(value)
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| (entry.locale, entry.value))
                .collect()
        })
        .map_err(|error| ScopeCatalogError(error.to_string()))
}

fn enabled_scopes() -> sea_orm::Select<scope::Entity> {
    scope::Entity::find()
        .filter(scope::Column::Enabled.eq(true))
        .order_by_asc(scope::Column::Code)
}

/// Protocol scopes and the scopes of the given enabled resources.
fn available(resources: &[String]) -> Condition {
    Condition::any()
        .add(scope::Column::ResourceId.is_null())
        .add(
            scope::Column::ResourceId.in_subquery(
                resource::Entity::find()
                    .select_only()
                    .column(resource::Column::Oid)
                    .filter(resource::Column::Enabled.eq(true))
                    .filter(resource::Column::Uri.is_in(resources))
                    .into_query(),
            ),
        )
}

impl ScopeCatalogRepositoryImpl {
    async fn names(
        &self,
        select: sea_orm::Select<scope::Entity>,
    ) -> Result<Vec<String>, ScopeCatalogError> {
        select
            .select_only()
            .column(scope::Column::Code)
            .into_tuple::<String>()
            .all(&self.db)
            .await
            .map_err(storage)
    }

    async fn descriptions(
        &self,
        select: sea_orm::Select<scope::Entity>,
        names: &[&str],
    ) -> Result<Vec<ScopeDescription>, ScopeCatalogError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        select
            .filter(scope::Column::Code.is_in(names.iter().copied()))
            .all(&self.db)
            .await
            .map_err(storage)?
            .into_iter()
            .map(description)
            .collect()
    }
}

#[async_trait::async_trait]
impl ScopeCatalogRepository for ScopeCatalogRepositoryImpl {
    async fn list_names(&self) -> Result<Vec<String>, ScopeCatalogError> {
        self.names(enabled_scopes()).await
    }

    async fn find_by_names(
        &self,
        names: &[&str],
    ) -> Result<Vec<ScopeDescription>, ScopeCatalogError> {
        self.descriptions(enabled_scopes(), names).await
    }

    async fn list_names_for_resources(
        &self,
        resources: &[String],
    ) -> Result<Vec<String>, ScopeCatalogError> {
        if resources.is_empty() {
            return self.list_names().await;
        }
        let mut names = self
            .names(enabled_scopes().filter(available(resources)))
            .await?;
        names.dedup();
        Ok(names)
    }

    async fn find_by_names_for_resources(
        &self,
        names: &[&str],
        resources: &[String],
    ) -> Result<Vec<ScopeDescription>, ScopeCatalogError> {
        if resources.is_empty() {
            return self.find_by_names(names).await;
        }
        self.descriptions(enabled_scopes().filter(available(resources)), names)
            .await
    }
}

fn description(model: scope::Model) -> Result<ScopeDescription, ScopeCatalogError> {
    Ok(ScopeDescription {
        code: model.code,
        name: model.name,
        names: text_map(model.names)?,
        description: model.description,
        descriptions: text_map(model.descriptions)?,
    })
}
