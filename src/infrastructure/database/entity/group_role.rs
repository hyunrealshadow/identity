use crate::database::timestamp::DbTimestamp;
use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "group_role")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique)]
    pub oid: Uuid,
    pub group_id: i64,
    pub role_id: i64,
    pub granted_by_user_id: Option<i64>,
    pub reason: String,
    #[sea_orm(default_value = true)]
    pub enabled: bool,
    pub revoked_at: Option<DbTimestamp>,
    #[sea_orm(default_expr = "Expr::cust(\"gen_random_uuid()\")")]
    pub version: Uuid,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::user_group::Entity",
        from = "Column::GroupId",
        to = "super::user_group::Column::Id"
    )]
    Group,
    #[sea_orm(
        belongs_to = "super::role::Entity",
        from = "Column::RoleId",
        to = "super::role::Column::Id"
    )]
    Role,
    #[sea_orm(
        belongs_to = "super::user::Entity",
        from = "Column::GrantedByUserId",
        to = "super::user::Column::Id"
    )]
    GrantedBy,
}

impl Related<super::user_group::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Group.def()
    }
}

impl Related<super::role::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Role.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
