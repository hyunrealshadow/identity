//! User role bindings, effective permissions and account summaries as read models.

use super::*;

fn permission_order(descending: bool) -> KeysetOrder {
    KeysetOrder::new(
        (scope::Entity, scope::Column::Code),
        (scope::Entity, scope::Column::Id),
        descending,
    )
}

impl RbacManagementRepositoryImpl {
    pub(crate) async fn user_version(
        &self,
        user_oid: UserOid,
    ) -> Result<Uuid, RbacManagementRepositoryError> {
        let user_id = require_user_id(&self.db, user_oid).await?;
        user_version(&self.db, user_id).await.map_err(storage)
    }

    pub(crate) async fn user_role_list(
        &self,
        query: UserRoleQuery,
    ) -> Result<UserRolePageData, RbacManagementRepositoryError> {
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
            select = select.filter(user::Column::Oid.eq(Uuid::from(user_oid)));
        }
        if let Some(role_oid) = query.role_oid {
            select = select.filter(role::Column::Oid.eq(Uuid::from(role_oid)));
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
            Ok::<_, RbacManagementRepositoryError>(PageItem {
                cursor: SortKey::created_at_id(item.created_at, id),
                item,
            })
        })?;
        txn.commit().await.map_err(storage)?;
        Ok(VersionedPage { page, user_version })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "user_role_grant_list"))]
    pub(crate) async fn user_role_grant_list(
        &self,
        query: UserRoleGrantQuery,
    ) -> Result<UserRoleGrantPageData, RbacManagementRepositoryError> {
        // Rows and the user version come from one REPEATABLE READ snapshot so
        // the version stays valid as the CAS input for this page.
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, query.user_oid).await?;
        let user_version = user_version(&txn, user_id).await.map_err(storage)?;
        let direct = (query.source != Some(AuthorizationSource::Group)).then(|| {
            let mut condition = Condition::all();
            if let Some(enabled) = query.enabled {
                condition = condition.add(user_role::Column::Enabled.eq(enabled));
            }
            GrantRow::direct(user_id, condition)
        });
        // Inherited roles are live grants; they have no revoked history.
        let group = (query.source != Some(AuthorizationSource::Direct)
            && query.enabled != Some(false))
        .then(|| GrantRow::group(user_id, Condition::all()));
        let Some(mut select) = GrantRow::union(direct.into_iter().chain(group)) else {
            txn.commit().await.map_err(storage)?;
            return Ok(VersionedPage {
                page: Page::empty(),
                user_version,
            });
        };
        GrantRow::order(query.order.is_descending())
            .apply(&mut select, &query.window)
            .map_err(storage)?;
        let rows = GrantRow::all(&txn, &select).await?;
        let page = KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let cursor = row.cursor();
            let created_at = utc(row.granted_at);
            let role_oid = RoleOid(row.role_oid);
            let item = match row.kind.as_str() {
                DIRECT_GRANT => UserRoleGrant::Direct(UserRoleRecord {
                    oid: UserRoleOid(row.tie_oid),
                    user_oid: query.user_oid,
                    role_oid,
                    granted_by_user_oid: row.granted_by_user_oid.map(UserOid::from_uuid),
                    reason: row.reason.ok_or_else(corrupt)?,
                    enabled: row.enabled.ok_or_else(corrupt)?,
                    revoked_at: row.revoked_at.map(utc),
                    version: row.version.ok_or_else(corrupt)?,
                    user_version,
                    created_at,
                    updated_at: row.updated_at.map(utc),
                }),
                GROUP_GRANT => UserRoleGrant::Group(InheritedUserRoleRecord {
                    user_oid: query.user_oid,
                    role_oid,
                    group_oid: GroupOid(row.group_oid.ok_or_else(corrupt)?),
                    membership_oid: GroupMembershipOid(row.membership_oid.ok_or_else(corrupt)?),
                    group_role_oid: GroupRoleOid(row.tie_oid),
                    created_at,
                }),
                _ => return Err(corrupt()),
            };
            Ok(PageItem { cursor, item })
        })?;
        txn.commit().await.map_err(storage)?;
        Ok(VersionedPage { page, user_version })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "effective_permission_count"))]
    pub(crate) async fn effective_count(
        &self,
        user_oid: UserOid,
        resource_oid: ResourceOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, RbacManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, user_oid).await?;
        let resource = require_resource(&txn, resource_oid).await?;
        let total = if resource.enabled {
            effective_permissions(user_id, &resource, source)
                .count(&txn)
                .await
                .map_err(storage)?
        } else {
            0
        };
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    pub(crate) async fn effective_list(
        &self,
        query: EffectivePermissionQuery,
    ) -> Result<EffectivePermissionPageData, RbacManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let user_id = require_user_id(&txn, query.user_oid).await?;
        let user_version = user_version(&txn, user_id).await.map_err(storage)?;
        let resource = require_resource(&txn, query.resource_oid).await?;
        if !resource.enabled {
            txn.commit().await.map_err(storage)?;
            return Ok(VersionedPage {
                page: Page::empty(),
                user_version,
            });
        }
        let models = effective_permissions(user_id, &resource, query.source)
            .keyset(
                &permission_order(query.order.is_descending()),
                &query.window,
            )
            .map_err(storage)?
            .all(&txn)
            .await
            .map_err(storage)?;
        let (models, bounds) = KeysetRows::from_fetched(&query.window, models).take();
        let ids = models.iter().map(|model| model.id).collect::<Vec<_>>();
        let mut sources = direct_permission_sources(&txn, user_id, &ids).await?;
        let mut group_sources = group_permission_sources(&txn, user_id, &ids).await?;
        txn.commit().await.map_err(storage)?;
        let items = models
            .into_iter()
            .map(|model| PageItem {
                cursor: SortKey::text_id(model.code.clone(), model.id),
                item: EffectivePermissionRecord {
                    permission_oid: ResourcePermissionOid(model.oid),
                    resource_oid: ResourceOid(resource.oid),
                    scope: model.code.clone(),
                    code: model.code,
                    sources: sources.remove(&model.id).unwrap_or_default(),
                    group_sources: group_sources.remove(&model.id).unwrap_or_default(),
                },
            })
            .collect();
        Ok(VersionedPage {
            page: bounds.into_page(items),
            user_version,
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_roles.count"))]
    pub(crate) async fn account_role_count(
        &self,
        user_oid: UserOid,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, RbacManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let Some(user_id) = enabled_user_id(&txn, user_oid).await.map_err(storage)? else {
            return Ok(0);
        };
        let mut total = 0;
        if source != Some(AuthorizationSource::Group) {
            total += user_role::Entity::find()
                .inner_join(role::Entity)
                .filter(user_role::Column::UserId.eq(user_id))
                .filter(live_user_role())
                .filter(role::Column::Enabled.eq(true))
                .count(&txn)
                .await
                .map_err(storage)?;
        }
        if source != Some(AuthorizationSource::Direct) {
            total += group_paths(user_id)
                .filter(role::Column::Enabled.eq(true))
                .count(&txn)
                .await
                .map_err(storage)?;
        }
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_roles.list"))]
    pub(crate) async fn account_role_list(
        &self,
        query: AccountRoleQuery,
    ) -> Result<Page<AccountRoleGrant>, RbacManagementRepositoryError> {
        let Some(user_id) = enabled_user_id(&self.db, query.user_oid)
            .await
            .map_err(storage)?
        else {
            return Ok(Page::empty());
        };
        let enabled_role = || Condition::all().add(role::Column::Enabled.eq(true));
        let direct = (query.source != Some(AuthorizationSource::Group))
            .then(|| GrantRow::direct(user_id, enabled_role().add(live_user_role())));
        let group = (query.source != Some(AuthorizationSource::Direct))
            .then(|| GrantRow::group(user_id, enabled_role()));
        let Some(mut select) = GrantRow::union(direct.into_iter().chain(group)) else {
            return Ok(Page::empty());
        };
        GrantRow::order(query.order.is_descending())
            .apply(&mut select, &query.window)
            .map_err(storage)?;
        let rows = GrantRow::all(&self.db, &select).await?;
        KeysetRows::from_fetched(&query.window, rows).into_page(|row| {
            let cursor = row.cursor();
            let granted_at = utc(row.granted_at);
            let role_oid = RoleOid(row.role_oid);
            let item = match row.kind.as_str() {
                DIRECT_GRANT => AccountRoleGrant::Direct {
                    role_oid,
                    granted_at,
                },
                GROUP_GRANT => AccountRoleGrant::Group {
                    role_oid,
                    group_oid: GroupOid(row.group_oid.ok_or_else(corrupt)?),
                    granted_at,
                },
                _ => return Err(corrupt()),
            };
            Ok(PageItem { cursor, item })
        })
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_permissions.count"))]
    pub(crate) async fn account_permission_count(
        &self,
        user_oid: UserOid,
        resource_oid: Option<ResourceOid>,
        source: Option<AuthorizationSource>,
    ) -> Result<u64, RbacManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let total = match enabled_user_id(&txn, user_oid).await.map_err(storage)? {
            Some(user_id) => account_permissions(user_id, resource_oid, source)
                .count(&txn)
                .await
                .map_err(storage)?,
            None => 0,
        };
        txn.commit().await.map_err(storage)?;
        Ok(total)
    }

    #[tracing::instrument(skip_all, name = "db.query", fields(db.operation = "account_permissions.list"))]
    pub(crate) async fn account_permission_list(
        &self,
        query: AccountPermissionQuery,
    ) -> Result<Page<AccountPermissionRecord>, RbacManagementRepositoryError> {
        let txn = begin_snapshot(&self.db).await.map_err(storage)?;
        let Some(user_id) = enabled_user_id(&txn, query.user_oid)
            .await
            .map_err(storage)?
        else {
            txn.commit().await.map_err(storage)?;
            return Ok(Page::empty());
        };
        let rows = account_permissions(user_id, query.resource_oid, query.source)
            .select_also(resource::Entity)
            .keyset(
                &permission_order(query.order.is_descending()),
                &query.window,
            )
            .map_err(storage)?
            .all(&txn)
            .await
            .map_err(storage)?;
        let (rows, bounds) = KeysetRows::from_fetched(&query.window, rows).take();
        let ids = rows.iter().map(|(scope, _)| scope.id).collect::<Vec<_>>();
        let mut sources = direct_permission_sources(&txn, user_id, &ids).await?;
        let mut group_sources = group_permission_sources(&txn, user_id, &ids).await?;
        txn.commit().await.map_err(storage)?;
        let items = rows
            .into_iter()
            .map(|(scope, resource)| {
                let resource = resource.ok_or_else(corrupt)?;
                let metadata = parse_localized_metadata(scope.names, scope.descriptions)?;
                Ok(PageItem {
                    cursor: SortKey::text_id(scope.code.clone(), scope.id),
                    item: AccountPermissionRecord {
                        permission_oid: ResourcePermissionOid(scope.oid),
                        resource_oid: ResourceOid(resource.oid),
                        resource_uri: resource.uri,
                        resource_name: resource.name,
                        scope: scope.code.clone(),
                        code: scope.code,
                        name: scope.name,
                        names: metadata.names,
                        description: scope.description,
                        descriptions: metadata.descriptions,
                        built_in: scope.built_in,
                        sources: sources.remove(&scope.id).unwrap_or_default(),
                        group_sources: group_sources.remove(&scope.id).unwrap_or_default(),
                    },
                })
            })
            .collect::<Result<_, RbacManagementRepositoryError>>()?;
        Ok(bounds.into_page(items))
    }
}

async fn require_user_id<C: ConnectionTrait>(
    db: &C,
    user_oid: UserOid,
) -> Result<i64, RbacManagementRepositoryError> {
    user_id_by_oid(db, user_oid)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::User))
}

async fn require_resource<C: ConnectionTrait>(
    db: &C,
    resource_oid: ResourceOid,
) -> Result<resource::Model, RbacManagementRepositoryError> {
    resource::Entity::find_by_id(Uuid::from(resource_oid))
        .one(db)
        .await
        .map_err(storage)?
        .ok_or_else(|| not_found(RbacEntityKind::Resource))
}
