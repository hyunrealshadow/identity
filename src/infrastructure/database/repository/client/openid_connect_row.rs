//! The OpenID Connect row of a client. Platforms, CORS origins and
//! credentials belong to that row, not to the client row itself.

use sea_orm::{
    ColumnTrait, ConnectionTrait, DbErr, EntityTrait, QueryFilter, QuerySelect, QueryTrait,
    sea_query::SelectStatement,
};

use crate::database::entity::client_openid_connect::{Column, Entity};

/// The `id` of the OpenID Connect row of the client `client_id`, as a subquery.
pub(crate) fn openid_connect_row_of(client_id: i64) -> SelectStatement {
    openid_connect_rows_of([client_id])
}

/// The `id`s of the OpenID Connect rows of the clients `client_ids`, as a
/// subquery.
pub(crate) fn openid_connect_rows_of(client_ids: impl IntoIterator<Item = i64>) -> SelectStatement {
    Entity::find()
        .select_only()
        .column(Column::Id)
        .filter(Column::ClientId.is_in(client_ids))
        .into_query()
}

/// The `id` of the OpenID Connect row of the client `client_id`.
pub(crate) async fn openid_connect_row_id<C: ConnectionTrait>(
    connection: &C,
    client_id: i64,
) -> Result<i64, DbErr> {
    Entity::find()
        .select_only()
        .column(Column::Id)
        .filter(Column::ClientId.eq(client_id))
        .into_tuple::<i64>()
        .one(connection)
        .await?
        .ok_or_else(|| DbErr::RecordNotFound("the OpenID Connect row of a client".to_owned()))
}
