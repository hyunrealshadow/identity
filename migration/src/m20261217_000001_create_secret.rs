use sea_orm_migration::{
    async_trait,
    prelude::{
        DbErr, DeriveIden, DeriveMigrationName, Index, MigrationTrait, SchemaManager, Table,
    },
    schema::{binary, pk_auto, string, timestamp_with_time_zone, uuid, uuid_uniq},
    sea_orm,
};

#[derive(DeriveMigrationName)]
pub struct Migration;

/// Secrets sealed at rest. Owners of several kinds keep the `oid` in place of
/// the plaintext, so the owner is a pair of kind and OID rather than a
/// foreign key; repositories keep both sides in step in one transaction.
#[derive(DeriveIden)]
pub enum Secret {
    Table,
    Id,
    Oid,
    OwnerKind,
    OwnerOid,
    Purpose,
    Scheme,
    Kid,
    WrappedDek,
    DekNonce,
    Nonce,
    Ciphertext,
    CreatedAt,
    UpdatedAt,
}

const OWNER_INDEX: &str = "idx_secret_owner";
const KID_INDEX: &str = "idx_secret_kid";

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(Secret::Table)
                    .if_not_exists()
                    .col(pk_auto(Secret::Id).big_integer())
                    .col(uuid_uniq(Secret::Oid))
                    .col(string(Secret::OwnerKind))
                    .col(uuid(Secret::OwnerOid))
                    .col(string(Secret::Purpose))
                    .col(string(Secret::Scheme))
                    .col(string(Secret::Kid))
                    .col(binary(Secret::WrappedDek))
                    .col(binary(Secret::DekNonce))
                    .col(binary(Secret::Nonce))
                    .col(binary(Secret::Ciphertext))
                    .col(timestamp_with_time_zone(Secret::CreatedAt))
                    .col(timestamp_with_time_zone(Secret::UpdatedAt))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name(OWNER_INDEX)
                    .table(Secret::Table)
                    .col(Secret::OwnerKind)
                    .col(Secret::OwnerOid)
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name(KID_INDEX)
                    .table(Secret::Table)
                    .col(Secret::Kid)
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for name in [KID_INDEX, OWNER_INDEX] {
            manager
                .drop_index(Index::drop().name(name).table(Secret::Table).to_owned())
                .await?;
        }
        manager
            .drop_table(Table::drop().table(Secret::Table).to_owned())
            .await
    }
}
