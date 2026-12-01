//! Current SeaORM persistence entity.

use super::{client::Entity as ClientEntity, scope::Entity as ScopeEntity};
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "client_scope")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique_key = "idx_client_scope_client_scope")]
    pub client_id: i64,
    #[sea_orm(unique_key = "idx_client_scope_client_scope")]
    pub scope_id: i64,
    /// The client itself holds this scope (client credentials and machine
    /// principals). Rows without it only bound user-delegated requests.
    #[sea_orm(default_value = false)]
    pub client_granted: bool,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::client::Entity",
        from = "Column::ClientId",
        to = "super::client::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Client,
    #[sea_orm(
        belongs_to = "super::scope::Entity",
        from = "Column::ScopeId",
        to = "super::scope::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Scope,
}

impl Related<ClientEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Client.def()
    }
}

impl Related<ScopeEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Scope.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
