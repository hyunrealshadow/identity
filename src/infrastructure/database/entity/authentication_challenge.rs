//! Shared persistence for short-lived authentication challenges.
use crate::database::timestamp::DbTimestamp;
use sea_orm::entity::prelude::*;

use super::{
    login::Entity as LoginEntity, session::Entity as SessionEntity, user::Entity as UserEntity,
};

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "authentication_challenge")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique)]
    #[sea_orm(default_expr = "Expr::cust(\"gen_random_uuid()\")")]
    pub oid: Uuid,
    #[sea_orm(indexed)]
    pub user_id: Option<i64>,
    #[sea_orm(indexed)]
    pub login_id: Option<i64>,
    #[sea_orm(indexed)]
    pub session_id: Option<i64>,
    pub method: String,
    pub purpose: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub state: Json,
    /// SHA-256 of an emailed link token, for links followed without an
    /// interaction.
    #[sea_orm(unique)]
    pub token_digest: Option<String>,
    pub sent_at: Option<DbTimestamp>,
    #[sea_orm(default_value = 0)]
    pub send_count: i32,
    pub window_started_at: Option<DbTimestamp>,
    #[sea_orm(indexed)]
    pub expires_at: DbTimestamp,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::user::Entity",
        from = "Column::UserId",
        to = "super::user::Column::Id",
        on_delete = "Cascade"
    )]
    User,
    #[sea_orm(
        belongs_to = "super::login::Entity",
        from = "Column::LoginId",
        to = "super::login::Column::Id",
        on_delete = "Cascade"
    )]
    Login,
    #[sea_orm(
        belongs_to = "super::session::Entity",
        from = "Column::SessionId",
        to = "super::session::Column::Id",
        on_delete = "Cascade"
    )]
    Session,
}

impl Related<UserEntity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}
impl Related<LoginEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Login.def()
    }
}
impl Related<SessionEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Session.def()
    }
}
impl ActiveModelBehavior for ActiveModel {}
