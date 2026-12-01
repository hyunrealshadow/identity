//! Current SeaORM persistence entity.

use super::{
    client::Entity as ClientEntity, client_authorization::Entity as ClientAuthorizationEntity,
    session::Entity as SessionEntity, user::Entity as UserEntity,
};
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "login")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique)]
    #[sea_orm(default_expr = "Expr::cust(\"gen_random_uuid()\")")]
    pub oid: Uuid,
    #[sea_orm(indexed)]
    pub client_id: i64,
    #[sea_orm(indexed)]
    pub client_authorization_id: i64,
    #[sea_orm(indexed)]
    pub session_id: Option<i64>,
    #[sea_orm(indexed)]
    pub user_id: Option<i64>,
    /// The identifier as entered, kept only while the instance conceals
    /// whether accounts exist.
    pub submitted_identifier: Option<String>,
    #[sea_orm(indexed)]
    pub status: String,
    pub failure_reason: Option<String>,
    #[sea_orm(default_value = 0)]
    pub failed_attempts: i32,
    pub acr: Option<String>,
    /// Requested classes in order of preference, as a JSON string array.
    #[sea_orm(default_expr = "Expr::cust(\"'[]'::jsonb\")")]
    pub requested_acr_values: Json,
    /// Authentication methods satisfied so far in this login interaction.
    #[sea_orm(
        column_type = "JsonBinary",
        default_expr = "Expr::cust(\"'[]'::jsonb\")"
    )]
    pub amr: Json,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
    #[sea_orm(indexed)]
    pub expires_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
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
        belongs_to = "super::client_authorization::Entity",
        from = "Column::ClientAuthorizationId",
        to = "super::client_authorization::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    ClientAuthorization,
    #[sea_orm(
        belongs_to = "super::session::Entity",
        from = "Column::SessionId",
        to = "super::session::Column::Id",
        on_update = "Cascade",
        on_delete = "SetNull"
    )]
    Session,
    #[sea_orm(
        belongs_to = "super::user::Entity",
        from = "Column::UserId",
        to = "super::user::Column::Id",
        on_update = "NoAction",
        on_delete = "Cascade"
    )]
    User,
}

impl Related<ClientEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Client.def()
    }
}

impl Related<ClientAuthorizationEntity> for Entity {
    fn to() -> RelationDef {
        Relation::ClientAuthorization.def()
    }
}

impl Related<SessionEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Session.def()
    }
}

impl Related<UserEntity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
