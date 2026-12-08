//! Direct user-role binding reads.

use super::*;

impl PgRoleRepository {
    pub(crate) async fn user_role_list(
        &self,
        query: UserRoleQuery,
    ) -> Result<UserRolePageData, AuthorizationRepositoryError> {
        // Page rows and the single-user version are read from one
        // REPEATABLE READ snapshot. A separate version query after the page
        // would let a concurrent assignment revoke the cursor's CAS metadata.
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_version = match query.user_oid {
            Some(user_oid) => {
                let user_id = require_user_id(&txn, user_oid).await?;
                Some(user_version(&txn, user_id).await.map_err(storage)?)
            }
            None => None,
        };
        let mut select = BindingRow::select();
        if let Some(user_oid) = query.user_oid {
            select = select.filter(user::Column::Oid.eq(user_oid.as_uuid()));
        }
        if let Some(role_oid) = query.role_oid {
            select = select.filter(role::Column::Oid.eq(role_oid.as_uuid()));
        }
        if let Some(enabled) = query.enabled {
            select = select.filter(user_role::Column::Enabled.eq(enabled));
        }
        let order = KeysetOrder::new(
            (user_role::Entity, user_role::Column::CreatedAt),
            (user_role::Entity, user_role::Column::Id),
            query.order.is_descending(),
        );
        let rows = select
            .keyset(&order, &query.window)
            .map_err(storage)?
            .into_model::<BindingRow>()
            .all(&txn)
            .await
            .map_err(storage)?;
        let page = KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let id = row.id;
            let item = row.into_record();
            Ok::<_, AuthorizationRepositoryError>(PageItem {
                cursor: SortKey::created_at_id(item.created_at, id),
                item,
            })
        })?;
        txn.commit().await.map_err(storage)?;
        Ok(VersionedPage { page, user_version })
    }
}

async fn require_user_id<C: ConnectionTrait>(
    db: &C,
    user_oid: UserOid,
) -> Result<i64, AuthorizationRepositoryError> {
    user_id_by_oid(db, user_oid)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(AuthorizationEntityKind::User))
}
