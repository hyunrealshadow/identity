use std::collections::HashSet;

use async_trait::async_trait;
use identity_application::{error::AppError, setting::runtime::RefreshableSetting};
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, JoinType, QueryFilter, QuerySelect, RelationTrait,
};

use crate::database::entity::{
    client::Column as ClientColumn,
    client_openid_connect::Relation as ClientOpenIdConnectRelation,
    client_openid_connect_cors_origin::{
        Column as ClientOpenIdConnectCorsOriginColumn,
        Entity as ClientOpenIdConnectCorsOriginEntity,
        Relation as ClientOpenIdConnectCorsOriginRelation,
    },
};
use crate::settings::cache::ReloadableCache;

/// A global, read-only setting derived from per-client CORS origin rows.
pub struct CachedCorsOrigins {
    db: DatabaseConnection,
    cache: ReloadableCache<HashSet<String>>,
}

impl CachedCorsOrigins {
    pub async fn new(db: DatabaseConnection) -> Result<Self, AppError> {
        let origins = Self::load(&db).await?;
        Ok(Self {
            db,
            cache: ReloadableCache::new(origins),
        })
    }

    /// Origins of enabled clients only; a disabled client's browser origins
    /// stop being allowed with the client itself.
    async fn load(db: &DatabaseConnection) -> Result<HashSet<String>, AppError> {
        ClientOpenIdConnectCorsOriginEntity::find()
            .select_only()
            .column(ClientOpenIdConnectCorsOriginColumn::Origin)
            .join(
                JoinType::InnerJoin,
                ClientOpenIdConnectCorsOriginRelation::OpenIdConnectClient.def(),
            )
            .join(
                JoinType::InnerJoin,
                ClientOpenIdConnectRelation::Client.def(),
            )
            .filter(ClientColumn::Enabled.eq(true))
            .distinct()
            .into_tuple::<String>()
            .all(db)
            .await
            .map(|origins| origins.into_iter().collect())
            .map_err(AppError::internal)
    }

    #[must_use]
    pub fn allows(&self, origin: &str) -> bool {
        self.cache.current().contains(origin)
    }
}

#[async_trait]
impl RefreshableSetting for CachedCorsOrigins {
    fn key(&self) -> &'static str {
        "openid_connect.cors_origins"
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        self.cache
            .refresh_with(|| Self::load(&self.db))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod cors_origin_tests {
    use std::collections::BTreeMap;

    use identity_application::setting::runtime::RefreshableSetting;
    use sea_orm::{DatabaseBackend, MockDatabase, Value};

    use super::CachedCorsOrigins;

    #[tokio::test]
    async fn reloads_origins_from_derived_table() {
        let row = |origin: &str| {
            BTreeMap::from([("origin".to_owned(), Value::String(Some(origin.to_owned())))])
        };
        let db = MockDatabase::new(DatabaseBackend::Postgres)
            .append_query_results([[row("https://first.example")]])
            .append_query_results([[row("http://localhost:3000")]])
            .into_connection();
        let cache = CachedCorsOrigins::new(db).await.unwrap();
        assert!(cache.allows("https://first.example"));
        assert!(!cache.allows("http://localhost:3000"));

        cache.refresh_value().await.unwrap();
        assert!(!cache.allows("https://first.example"));
        assert!(cache.allows("http://localhost:3000"));
    }
}
