//! Current SeaORM persistence entity.

use super::{
    client::Entity as ClientEntity,
    client_openid_connect_cors_origin::Entity as ClientOpenIdConnectCorsOriginEntity,
    client_openid_connect_credential::Entity as ClientOpenIdConnectCredentialEntity,
    client_openid_connect_platform::Entity as ClientOpenIdConnectPlatformEntity,
};
use crate::database::timestamp::DbTimestamp;

use sea_orm::entity::prelude::*;

#[sea_orm::compact_model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "client_openid_connect")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i64,
    #[sea_orm(unique)]
    pub client_id: i64,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub post_logout_redirect_uris: Option<Json>,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: Option<bool>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub response_types: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub grant_types: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub contacts: Option<Json>,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub sector_identifier_uri: Option<String>,
    pub subject_type: Option<String>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub id_token_signed_response_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub id_token_encrypted_response_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub id_token_encrypted_response_encs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub userinfo_signed_response_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub userinfo_encrypted_response_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub userinfo_encrypted_response_encs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub request_object_signing_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub request_object_encryption_algs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub request_object_encryption_encs: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub token_endpoint_auth_methods: Option<Json>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub token_endpoint_auth_signing_algs: Option<Json>,
    pub default_max_age: Option<i32>,
    pub require_auth_time: Option<bool>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub default_acr_values: Option<Json>,
    pub initiate_login_uri: Option<String>,
    #[sea_orm(column_type = "JsonBinary", nullable)]
    pub request_uris: Option<Json>,
    #[sea_orm(column_type = "JsonBinary")]
    #[sea_orm(default_expr = "Expr::cust(\"'{}'::jsonb\")")]
    pub settings: Json,
    #[sea_orm(default_expr = "Expr::current_timestamp()")]
    pub created_at: DbTimestamp,
    pub updated_at: Option<DbTimestamp>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::client_openid_connect_credential::Entity")]
    Credentials,
    #[sea_orm(has_many = "super::client_openid_connect_platform::Entity")]
    Platforms,
    #[sea_orm(has_many = "super::client_openid_connect_cors_origin::Entity")]
    CorsOrigins,
    #[sea_orm(
        belongs_to = "super::client::Entity",
        from = "Column::ClientId",
        to = "super::client::Column::Id",
        on_update = "Cascade",
        on_delete = "Cascade"
    )]
    Client,
}

impl Related<ClientEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Client.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl Related<ClientOpenIdConnectCredentialEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Credentials.def()
    }
}
impl Related<ClientOpenIdConnectPlatformEntity> for Entity {
    fn to() -> RelationDef {
        Relation::Platforms.def()
    }
}
impl Related<ClientOpenIdConnectCorsOriginEntity> for Entity {
    fn to() -> RelationDef {
        Relation::CorsOrigins.def()
    }
}
