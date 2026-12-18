//! OpenID Connect client platform persistence entity.

use super::{
    client::Entity as ClientEntity,
    client_openid_connect::{Entity as OidcClientEntity, Relation as ClientOpenIdConnectRelation},
};
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "client_openid_connect_platform")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique_key = "idx_client_openid_connect_platform_oidc_id_platform")]
    pub client_openid_connect_id: i64,
    #[sea_orm(unique_key = "idx_client_openid_connect_platform_oidc_id_platform")]
    pub platform: String,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub redirect_uris: Option<Json>,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::client_openid_connect::Entity",
        from = "Column::ClientOpenidConnectId",
        to = "super::client_openid_connect::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    OpenIdConnectClient,
}

impl Related<OidcClientEntity> for Entity {
    fn to() -> RelationDef {
        Relation::OpenIdConnectClient.def()
    }
}

impl Related<ClientEntity> for Entity {
    fn to() -> RelationDef {
        ClientOpenIdConnectRelation::Client.def()
    }
    fn via() -> Option<RelationDef> {
        Some(Relation::OpenIdConnectClient.def())
    }
}

impl ActiveModelBehavior for ActiveModel {}
