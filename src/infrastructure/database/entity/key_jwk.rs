//! Current SeaORM persistence entity.

use super::key::Entity as KeyEntity;
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "key_jwk")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    #[sea_orm(unique)]
    pub oid: Uuid,
    pub key_oid: Uuid,
    pub algorithm: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub jwk: Json,
    pub created_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::key::Entity",
        from = "Column::KeyOid",
        to = "super::key::Column::Oid",
        on_update = "NoAction",
        on_delete = "Cascade"
    )]
    Key,
}

impl Related<KeyEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Key.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
