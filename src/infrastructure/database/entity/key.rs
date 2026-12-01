//! Current SeaORM persistence entity.

use super::key_jwk::Entity as KeyJwkEntity;
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "key")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    #[sea_orm(unique)]
    pub oid: Uuid,
    pub r#type: String,
    #[sea_orm(column_type = "JsonBinary")]
    pub data: Json,
    pub expires_at: DbTimestamp,
    pub revoked_at: Option<DbTimestamp>,
    pub rotated_from_oid: Option<Uuid>,
    pub rotated_at: Option<DbTimestamp>,
    pub created_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::key_jwk::Entity")]
    KeyJwk,
}

impl Related<KeyJwkEntity> for Entity {
    fn to() -> RelationDef {
        Relation::KeyJwk.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
