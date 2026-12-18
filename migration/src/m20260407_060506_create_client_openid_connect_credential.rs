use sea_orm_migration::prelude::Alias;
use sea_orm_migration::prelude::Func;
use sea_orm_migration::{
    async_trait,
    prelude::{
        DbErr, DeriveIden, DeriveMigrationName, Expr, ForeignKey, ForeignKeyAction, Index,
        MigrationTrait, SchemaManager, Table,
    },
    schema::{
        big_integer, json_binary, pk_auto, string, timestamp_with_time_zone,
        timestamp_with_time_zone_null, uuid_uniq,
    },
    sea_orm,
};

use crate::m20260407_060453_create_client_openid_connect::ClientOpenIdConnect;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
pub enum ClientOpenIdConnectCredential {
    #[sea_orm(iden = "client_openid_connect_credential")]
    Table,
    Id,
    Oid,
    #[sea_orm(iden = "client_openid_connect_id")]
    ClientOpenIdConnectId,
    Type,
    Data,
    Hint,
    ExpiresAt,
    RevokedAt,
    CreatedAt,
    UpdatedAt,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(ClientOpenIdConnectCredential::Table)
                    .if_not_exists()
                    .col(pk_auto(ClientOpenIdConnectCredential::Id).big_integer())
                    .col(
                        uuid_uniq(ClientOpenIdConnectCredential::Oid)
                            .default(Func::cust(Alias::new("gen_random_uuid"))),
                    )
                    .col(big_integer(
                        ClientOpenIdConnectCredential::ClientOpenIdConnectId,
                    ))
                    .col(string(ClientOpenIdConnectCredential::Type))
                    .col(json_binary(ClientOpenIdConnectCredential::Data))
                    .col(string(ClientOpenIdConnectCredential::Hint))
                    .col(timestamp_with_time_zone(
                        ClientOpenIdConnectCredential::ExpiresAt,
                    ))
                    .col(timestamp_with_time_zone_null(
                        ClientOpenIdConnectCredential::RevokedAt,
                    ))
                    .col(
                        timestamp_with_time_zone(ClientOpenIdConnectCredential::CreatedAt)
                            .default(Expr::current_timestamp()),
                    )
                    .col(timestamp_with_time_zone_null(
                        ClientOpenIdConnectCredential::UpdatedAt,
                    ))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_client_openid_connect_credential_client_openid_connect")
                            .from(
                                ClientOpenIdConnectCredential::Table,
                                ClientOpenIdConnectCredential::ClientOpenIdConnectId,
                            )
                            .to(ClientOpenIdConnect::Table, ClientOpenIdConnect::Id)
                            .on_delete(ForeignKeyAction::Cascade)
                            .on_update(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .table(ClientOpenIdConnectCredential::Table)
                    .name("idx_client_openid_connect_credential_oidc_id_type")
                    .col(ClientOpenIdConnectCredential::ClientOpenIdConnectId)
                    .col(ClientOpenIdConnectCredential::Type)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_index(
                Index::drop()
                    .table(ClientOpenIdConnectCredential::Table)
                    .name("idx_client_openid_connect_credential_oidc_id_type")
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(ClientOpenIdConnectCredential::Table)
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}
