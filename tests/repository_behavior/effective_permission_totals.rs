use super::{isolated, row, sql, user};
use identity_application::rbac::AuthorizationSource;
use identity_domain::{
    authorization::{
        AccountGroupQuery, AccountPermissionQuery, AccountRoleGrant, AccountRoleQuery,
        AuthorityQueryRepository, EffectivePermissionOrder, EffectivePermissionQuery, GroupOid,
        GroupOrder, GroupRepository, ManagementScope, ResourceOid, RoleOid, UserRoleGrant,
        UserRoleGrantQuery, UserRoleOrder, built_in_permission_oid,
    },
    pagination::{PageDirection, PageItem, PageWindow, SortKey},
    protocol::API_RESOURCE,
    user::UserOid,
};
use identity_infrastructure::database::repository::authorization::{
    PgAuthorityQueryRepository, PgGroupRepository,
};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_effective_permission_totals_follow_live_union_and_relay_pages() {
    isolated(|db| async move {
        let (subject, user_oid) = user(&db, "permission-total-subject").await;
        let (_, other_user) = user(&db, "permission-total-other").await;
        let resource = Uuid::new_v4();
        let other_resource = Uuid::new_v4();
        sql(&db, &format!(r#"
            INSERT INTO resource(oid,uri,name) VALUES ('{resource}','urn:permission-total:one','One'),('{other_resource}','urn:permission-total:two','Two');
            INSERT INTO scope(id,resource_id,code,name,description,enabled)
                SELECT n, (SELECT id FROM resource WHERE oid='{resource}'), 'read.' || lpad(n::text,3,'0'), 'Read', '', n <> 106 FROM generate_series(1,107) n;
            INSERT INTO scope(id,resource_id,code,name,description) VALUES (108,(SELECT id FROM resource WHERE oid='{other_resource}'),'read.other','Other','');
            INSERT INTO role(id,oid,name,enabled) VALUES (1,gen_random_uuid(),'Direct',true),(2,gen_random_uuid(),'Group',true),(3,gen_random_uuid(),'Disabled',false);
            INSERT INTO role_permission(oid,role_id,scope_id) SELECT gen_random_uuid(),1,n FROM generate_series(1,100) n;
            INSERT INTO role_permission(oid,role_id,scope_id) SELECT gen_random_uuid(),2,n FROM generate_series(1,105) n WHERE n<=5 OR n>100;
            INSERT INTO role_permission(oid,role_id,scope_id) VALUES(gen_random_uuid(),1,106),(gen_random_uuid(),3,107),(gen_random_uuid(),1,108);
            INSERT INTO user_role(oid,user_id,role_id,reason) VALUES(gen_random_uuid(),{subject},1,''),(gen_random_uuid(),{subject},3,'');
            INSERT INTO user_group(id,oid,name) VALUES(1,gen_random_uuid(),'Test group');
            INSERT INTO group_membership(oid,group_id,user_id,reason) VALUES(gen_random_uuid(),1,{subject},'');
            INSERT INTO group_role(oid,group_id,role_id,reason) VALUES(gen_random_uuid(),1,2,'');
        "#)).await;
        let repo = PgAuthorityQueryRepository::new(db.clone());
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),105);
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(other_user),ResourceOid::from_uuid(resource),None).await.unwrap(),0);
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(other_resource),None).await.unwrap(),1);
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),Some(AuthorizationSource::Direct)).await.unwrap(),100);
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),Some(AuthorizationSource::Group)).await.unwrap(),10);
        let group_only=repo.list_effective_permissions(EffectivePermissionQuery {user_oid:UserOid::from_uuid(user_oid),resource_oid:ResourceOid::from_uuid(resource),source:Some(AuthorizationSource::Group),order:EffectivePermissionOrder::CodeAsc,window:PageWindow{direction:PageDirection::Forward,after:None,before:None,limit:3}}).await.unwrap();
        assert_eq!(group_only.page.items.iter().map(|entry|entry.item.code.as_str()).collect::<Vec<_>>(),["read.001","read.002","read.003"]);
        assert!(group_only.page.items.iter().all(|entry|!entry.item.group_sources.is_empty()));
        let after_overlap=repo.list_effective_permissions(EffectivePermissionQuery {user_oid:UserOid::from_uuid(user_oid),resource_oid:ResourceOid::from_uuid(resource),source:Some(AuthorizationSource::Group),order:EffectivePermissionOrder::CodeAsc,window:PageWindow{direction:PageDirection::Forward,after:Some(group_only.page.items.last().unwrap().cursor.clone()),before:None,limit:5}}).await.unwrap();
        assert_eq!(after_overlap.page.items.iter().map(|entry|entry.item.code.as_str()).collect::<Vec<_>>(),["read.004","read.005","read.101","read.102","read.103"],"group pages skip direct-only scopes");
        for order in [EffectivePermissionOrder::CodeAsc,EffectivePermissionOrder::CodeDesc] {
            let query=EffectivePermissionQuery {user_oid:UserOid::from_uuid(user_oid),resource_oid:ResourceOid::from_uuid(resource),source:None,order,window:PageWindow{direction:PageDirection::Forward,after:None,before:None,limit:100}};
            let first=repo.list_effective_permissions(query.clone()).await.unwrap();
            assert_eq!(first.page.items.len(),100);
            assert!(first.page.has_next_page && !first.page.has_previous_page);
            let second=repo.list_effective_permissions(EffectivePermissionQuery {window:PageWindow{after:Some(first.page.items.last().unwrap().cursor.clone()),..query.window.clone()},..query.clone()}).await.unwrap();
            assert_eq!(second.page.items.len(),5);
            assert!(!second.page.has_next_page && second.page.has_previous_page);
            let previous=repo.list_effective_permissions(EffectivePermissionQuery {window:PageWindow{direction:PageDirection::Backward,before:Some(second.page.items[0].cursor.clone()),..query.window.clone()},..query.clone()}).await.unwrap();
            assert_eq!(previous.page.items.iter().map(|entry|&entry.item.code).collect::<Vec<_>>(),first.page.items.iter().map(|entry|&entry.item.code).collect::<Vec<_>>());
            assert!(!previous.page.has_previous_page && previous.page.has_next_page);
            assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),105);
        }
        let first=repo.list_effective_permissions(EffectivePermissionQuery {user_oid:UserOid::from_uuid(user_oid),resource_oid:ResourceOid::from_uuid(resource),source:None,order:EffectivePermissionOrder::CodeAsc,window:PageWindow{direction:PageDirection::Forward,after:None,before:None,limit:100}}).await.unwrap();
        assert_eq!(first.page.items[0].item.sources.len(),1);
        assert_eq!(first.page.items[0].item.group_sources.len(),1,"overlapping sources stay visible but do not multiply totals");
        sql(&db,"UPDATE user_group SET enabled=false WHERE id=1").await;
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),100);
        sql(&db,"UPDATE user_group SET enabled=true WHERE id=1; UPDATE role SET enabled=false WHERE id=1").await;
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),10);
        sql(&db,&format!("UPDATE resource SET enabled=false WHERE oid='{resource}'")).await;
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),0);
        sql(&db,&format!(r#"UPDATE resource SET enabled=true WHERE oid='{resource}'; UPDATE "user" SET enabled=false WHERE id={subject}"#)).await;
        assert_eq!(repo.count_effective_permissions(UserOid::from_uuid(user_oid),ResourceOid::from_uuid(resource),None).await.unwrap(),0);
        let count:i64=row(&db,"SELECT count(*)::bigint AS n FROM scope").await.try_get("","n").unwrap();
        assert_eq!(count,108,"disabled and unrelated scopes remain stored");
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_user_role_grants_merge_direct_and_inherited_roles_by_source() {
    isolated(|db| async move {
        let (subject, user_oid) = user(&db, "role-grant-subject").await;
        sql(&db, &format!(r#"
            INSERT INTO role(id,oid,name,enabled) VALUES (1,gen_random_uuid(),'Direct',true),(2,gen_random_uuid(),'Shared',true),(3,gen_random_uuid(),'Revoked',true),(4,gen_random_uuid(),'Hidden',true);
            INSERT INTO user_role(oid,user_id,role_id,reason,created_at) VALUES(gen_random_uuid(),{subject},1,'direct',now()-interval '5 days'),(gen_random_uuid(),{subject},2,'direct',now()-interval '4 days');
            INSERT INTO user_role(oid,user_id,role_id,reason,enabled,revoked_at,created_at) VALUES(gen_random_uuid(),{subject},3,'old',false,now(),now()-interval '6 days');
            INSERT INTO user_group(id,oid,name) VALUES(1,gen_random_uuid(),'Active'),(2,gen_random_uuid(),'Disabled');
            UPDATE user_group SET enabled=false WHERE id=2;
            INSERT INTO group_membership(oid,group_id,user_id,reason,created_at) VALUES(gen_random_uuid(),1,{subject},'',now()-interval '3 days'),(gen_random_uuid(),2,{subject},'',now()-interval '3 days');
            INSERT INTO group_role(oid,group_id,role_id,reason,created_at) VALUES(gen_random_uuid(),1,2,'',now()-interval '2 days'),(gen_random_uuid(),2,4,'',now()-interval '2 days');
        "#)).await;
        let repo = PgAuthorityQueryRepository::new(db.clone());
        let query = |source, enabled, limit| UserRoleGrantQuery {
            user_oid: UserOid::from_uuid(user_oid),
            source,
            enabled,
            order: UserRoleOrder::CreatedAtDesc,
            window: PageWindow {
                direction: PageDirection::Forward,
                after: None,
                before: None,
                limit,
            },
        };
        let kinds = |items: &[PageItem<UserRoleGrant, SortKey>]| {
            items
                .iter()
                .map(|entry| match &entry.item {
                    UserRoleGrant::Direct(record) => ("direct", record.enabled),
                    UserRoleGrant::Group(_) => ("group", true),
                })
                .collect::<Vec<_>>()
        };

        let all = repo.list_user_role_grants(query(None, None, 10)).await.unwrap();
        assert_eq!(
            kinds(&all.page.items),
            [("group", true), ("direct", true), ("direct", true), ("direct", false)],
            "a role held both ways appears once per source; disabled groups grant nothing"
        );
        let active = repo.list_user_role_grants(query(None, Some(true), 10)).await.unwrap();
        assert_eq!(active.page.items.len(), 3);
        let revoked = repo.list_user_role_grants(query(None, Some(false), 10)).await.unwrap();
        assert_eq!(kinds(&revoked.page.items), [("direct", false)], "inherited roles have no revoked history");
        let inherited = repo
            .list_user_role_grants(query(Some(AuthorizationSource::Group), None, 10))
            .await
            .unwrap();
        assert_eq!(kinds(&inherited.page.items), [("group", true)]);
        let direct = repo
            .list_user_role_grants(query(Some(AuthorizationSource::Direct), Some(true), 10))
            .await
            .unwrap();
        assert_eq!(kinds(&direct.page.items), [("direct", true), ("direct", true)]);

        let first = repo.list_user_role_grants(query(None, None, 2)).await.unwrap();
        assert!(first.page.has_next_page && !first.page.has_previous_page);
        let base_two = query(None, None, 2);
        let second = repo
            .list_user_role_grants(UserRoleGrantQuery {
                window: PageWindow {
                    after: Some(first.page.items.last().unwrap().cursor.clone()),
                    ..base_two.window.clone()
                },
                ..base_two.clone()
            })
            .await
            .unwrap();
        assert_eq!(kinds(&second.page.items), [("direct", true), ("direct", false)]);
        assert!(!second.page.has_next_page && second.page.has_previous_page);
        let back = repo
            .list_user_role_grants(UserRoleGrantQuery {
                window: PageWindow {
                    direction: PageDirection::Backward,
                    before: Some(second.page.items[0].cursor.clone()),
                    ..base_two.window.clone()
                },
                ..base_two
            })
            .await
            .unwrap();
        assert_eq!(
            back.page.items.iter().map(|entry| entry.cursor.clone()).collect::<Vec<_>>(),
            first.page.items.iter().map(|entry| entry.cursor.clone()).collect::<Vec<_>>()
        );
        assert!(!back.page.has_previous_page && back.page.has_next_page);
        assert_eq!(all.user_version, first.user_version);

        sql(&db, &format!("UPDATE group_membership SET enabled=false, revoked_at=now() WHERE user_id={subject} AND group_id=1")).await;
        let after_leave = repo.list_user_role_grants(query(Some(AuthorizationSource::Group), None, 10)).await.unwrap();
        assert!(after_leave.page.items.is_empty(), "leaving the group removes its roles immediately");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_account_groups_list_active_memberships_and_batch_lookup() {
    isolated(|db| async move {
        let (subject, user_oid) = user(&db, "account-group-subject").await;
        let (other, other_oid) = user(&db, "account-group-other").await;
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();
        let g3 = Uuid::new_v4();
        let g_disabled = Uuid::new_v4();
        let g_revoked = Uuid::new_v4();
        let g_disabled_membership = Uuid::new_v4();
        let g_other = Uuid::new_v4();
        sql(
            &db,
            &format!(
                r#"
                INSERT INTO user_group(id, oid, name, built_in, enabled) VALUES
                    (1, '{g1}', 'Alpha', false, true),
                    (2, '{g2}', 'Beta', true, true),
                    (3, '{g3}', 'Gamma', false, true),
                    (4, '{g_disabled}', 'Disabled', false, false),
                    (6, '{g_revoked}', 'RevokedMembership', false, true),
                    (7, '{g_disabled_membership}', 'DisabledMembership', false, true),
                    (8, '{g_other}', 'Other', false, true);
                INSERT INTO group_membership(oid, group_id, user_id, reason, enabled, revoked_at, created_at) VALUES
                    (gen_random_uuid(), 1, {subject}, '', true, NULL, now() - interval '4 hours'),
                    (gen_random_uuid(), 2, {subject}, '', true, NULL, now() - interval '3 hours'),
                    (gen_random_uuid(), 3, {subject}, '', true, NULL, now() - interval '2 hours'),
                    (gen_random_uuid(), 4, {subject}, '', true, NULL, now() - interval '1 hour'),
                    (gen_random_uuid(), 6, {subject}, '', false, now(), now() - interval '1 hour'),
                    (gen_random_uuid(), 7, {subject}, '', false, NULL, now() - interval '1 hour'),
                    (gen_random_uuid(), 8, {other}, '', true, NULL, now() - interval '1 hour');
                "#
            ),
        )
        .await;

        let repo = PgGroupRepository::new(db.clone());
        assert!(repo.find_groups(Vec::new()).await.unwrap().is_empty());
        let found = repo
            .find_groups(vec![
                GroupOid::from_uuid(g1),
                GroupOid::from_uuid(g2),
                GroupOid::from_uuid(Uuid::new_v4()),
            ])
            .await
            .unwrap();
        let found_oids = found.iter().map(|group| group.oid).collect::<Vec<_>>();
        assert_eq!(found_oids.len(), 2);
        assert!(found_oids.contains(&GroupOid::from_uuid(g1)));
        assert!(found_oids.contains(&GroupOid::from_uuid(g2)));

        assert_eq!(repo.count_account_groups(UserOid::from_uuid(user_oid)).await.unwrap(), 3);
        assert_eq!(repo.count_account_groups(UserOid::from_uuid(other_oid)).await.unwrap(), 1);

        let desc_all = repo
            .list_account_groups(AccountGroupQuery {
                user_oid: UserOid::from_uuid(user_oid),
                order: GroupOrder::CreatedAtDesc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap();
        assert_eq!(
            desc_all
                .items
                .iter()
                .map(|entry| entry.item.group.name.as_str())
                .collect::<Vec<_>>(),
            ["Gamma", "Beta", "Alpha"]
        );
        assert!(desc_all.items[0].item.joined_at > desc_all.items[1].item.joined_at);
        assert!(desc_all.items[1].item.joined_at > desc_all.items[2].item.joined_at);
        assert!(!desc_all.items[0].item.group.built_in);
        assert!(desc_all.items[1].item.group.built_in);

        for (order, expected) in [
            (GroupOrder::CreatedAtAsc, ["Alpha", "Beta", "Gamma"]),
            (GroupOrder::CreatedAtDesc, ["Gamma", "Beta", "Alpha"]),
        ] {
            let base = AccountGroupQuery {
                user_oid: UserOid::from_uuid(user_oid),
                order,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 2,
                },
            };
            let first = repo.list_account_groups(base.clone()).await.unwrap();
            assert_eq!(
                first
                    .items
                    .iter()
                    .map(|entry| entry.item.group.name.as_str())
                    .collect::<Vec<_>>(),
                &expected[..2]
            );
            assert!(!first.has_previous_page && first.has_next_page);

            let second = repo
                .list_account_groups(AccountGroupQuery {
                    window: PageWindow {
                        after: Some(first.items.last().unwrap().cursor.clone()),
                        ..base.window.clone()
                    },
                    ..base.clone()
                })
                .await
                .unwrap();
            assert_eq!(
                second
                    .items
                    .iter()
                    .map(|entry| entry.item.group.name.as_str())
                    .collect::<Vec<_>>(),
                &expected[2..]
            );
            assert!(second.has_previous_page && !second.has_next_page);

            let back = repo
                .list_account_groups(AccountGroupQuery {
                    window: PageWindow {
                        direction: PageDirection::Backward,
                        before: Some(second.items[0].cursor.clone()),
                        ..base.window.clone()
                    },
                    ..base
                })
                .await
                .unwrap();
            assert_eq!(
                back.items
                    .iter()
                    .map(|entry| entry.item.group.name.as_str())
                    .collect::<Vec<_>>(),
                &expected[..2]
            );
            assert!(!back.has_previous_page && back.has_next_page);
        }

        sql(
            &db,
            &format!(r#"UPDATE "user" SET enabled = false WHERE id = {subject}"#),
        )
        .await;
        assert_eq!(repo.count_account_groups(UserOid::from_uuid(user_oid)).await.unwrap(), 0);
        let disabled_page = repo
            .list_account_groups(AccountGroupQuery {
                user_oid: UserOid::from_uuid(user_oid),
                order: GroupOrder::CreatedAtDesc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap();
        assert!(disabled_page.items.is_empty());
        assert!(!disabled_page.has_previous_page && !disabled_page.has_next_page);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_account_roles_and_permissions_follow_active_self_service_rules() {
    isolated(|db| async move {
        let (subject, user_oid) = user(&db, "account-access-subject").await;
        let graphql_res = Uuid::new_v4();
        let orders_res = Uuid::new_v4();
        let disabled_res = Uuid::new_v4();
        let trusted_scope_oid = built_in_permission_oid(ManagementScope::UsersRead).as_uuid();
        let trusted_scope_code = ManagementScope::UsersRead.name();
        let r_direct = Uuid::new_v4();
        let r_group = Uuid::new_v4();
        let r_disabled = Uuid::new_v4();
        let r_revoked = Uuid::new_v4();
        let r_inactive_group = Uuid::new_v4();
        let g_active = Uuid::new_v4();
        let g_disabled = Uuid::new_v4();
        let g_revoked_member = Uuid::new_v4();

        sql(
            &db,
            &format!(
                r#"
                INSERT INTO resource(oid, uri, name, enabled) VALUES
                    ('{graphql_res}', '{API_RESOURCE}', 'Identity API', true),
                    ('{orders_res}', 'urn:orders:api', 'Orders', true),
                    ('{disabled_res}', 'urn:disabled:api', 'Disabled API', false);
                INSERT INTO scope(id, oid, resource_id, code, name, names, description, descriptions, built_in, enabled) VALUES
                    (1, '{trusted_scope_oid}', (SELECT id FROM resource WHERE oid='{graphql_res}'), '{trusted_scope_code}', 'Read users', '{{"zh-CN":"读取用户"}}'::jsonb, 'Read directory', '{{"zh-CN":"查看用户目录"}}'::jsonb, true, true),
                    (2, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{graphql_res}'), 'custom.untrusted', 'Untrusted', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (3, gen_random_uuid(), NULL, 'openid', 'OpenID', '{{}}'::jsonb, '', '{{}}'::jsonb, true, true),
                    (4, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.read', 'Read orders', '{{"zh-CN":"读取订单"}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (5, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.write', 'Write orders', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (6, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.disabled', 'Disabled scope', '{{}}'::jsonb, '', '{{}}'::jsonb, false, false),
                    (7, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{disabled_res}'), 'disabled.read', 'Disabled resource scope', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (8, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.disabled_role', 'Via disabled role', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (9, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.revoked_role', 'Via revoked role', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true),
                    (10, gen_random_uuid(), (SELECT id FROM resource WHERE oid='{orders_res}'), 'orders.hidden_group', 'Via inactive group', '{{}}'::jsonb, '', '{{}}'::jsonb, false, true);
                INSERT INTO role(id, oid, name, enabled) VALUES
                    (1, '{r_direct}', 'DirectReader', true),
                    (2, '{r_group}', 'GroupWriter', true),
                    (3, '{r_disabled}', 'DisabledRole', false),
                    (4, '{r_revoked}', 'RevokedDirectRole', true),
                    (5, '{r_inactive_group}', 'InactiveGroupRole', true);
                INSERT INTO role_permission(oid, role_id, scope_id) VALUES
                    (gen_random_uuid(), 1, 1),
                    (gen_random_uuid(), 1, 2),
                    (gen_random_uuid(), 1, 3),
                    (gen_random_uuid(), 1, 4),
                    (gen_random_uuid(), 1, 6),
                    (gen_random_uuid(), 1, 7),
                    (gen_random_uuid(), 2, 4),
                    (gen_random_uuid(), 2, 5),
                    (gen_random_uuid(), 3, 8),
                    (gen_random_uuid(), 4, 9),
                    (gen_random_uuid(), 5, 10);
                INSERT INTO user_role(oid, user_id, role_id, reason, enabled, revoked_at, created_at) VALUES
                    (gen_random_uuid(), {subject}, 1, '', true, NULL, now() - interval '5 hours'),
                    (gen_random_uuid(), {subject}, 3, '', true, NULL, now() - interval '4 hours'),
                    (gen_random_uuid(), {subject}, 4, '', false, now(), now() - interval '4 hours');
                INSERT INTO user_group(id, oid, name, enabled) VALUES
                    (1, '{g_active}', 'ActiveGroup', true),
                    (2, '{g_disabled}', 'DisabledGroup', false),
                    (4, '{g_revoked_member}', 'RevokedMemberGroup', true);
                INSERT INTO group_membership(oid, group_id, user_id, reason, enabled, revoked_at, created_at) VALUES
                    (gen_random_uuid(), 1, {subject}, '', true, NULL, now() - interval '4 hours'),
                    (gen_random_uuid(), 2, {subject}, '', true, NULL, now() - interval '4 hours'),
                    (gen_random_uuid(), 4, {subject}, '', false, now(), now() - interval '4 hours');
                INSERT INTO group_role(oid, group_id, role_id, reason, enabled, revoked_at, created_at) VALUES
                    (gen_random_uuid(), 1, 2, '', true, NULL, now() - interval '3 hours'),
                    (gen_random_uuid(), 1, 3, '', true, NULL, now() - interval '3 hours'),
                    (gen_random_uuid(), 2, 5, '', true, NULL, now() - interval '3 hours'),
                    (gen_random_uuid(), 4, 5, '', true, NULL, now() - interval '3 hours');
                "#
            ),
        )
        .await;

        let repo = PgAuthorityQueryRepository::new(db.clone());

        assert_eq!(repo.count_account_roles(UserOid::from_uuid(user_oid), None).await.unwrap(), 2);
        assert_eq!(
            repo.count_account_roles(UserOid::from_uuid(user_oid), Some(AuthorizationSource::Direct))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            repo.count_account_roles(UserOid::from_uuid(user_oid), Some(AuthorizationSource::Group))
                .await
                .unwrap(),
            1
        );

        let role_base = AccountRoleQuery {
            user_oid: UserOid::from_uuid(user_oid),
            source: None,
            order: UserRoleOrder::CreatedAtDesc,
            window: PageWindow {
                direction: PageDirection::Forward,
                after: None,
                before: None,
                limit: 1,
            },
        };
        let roles_first = repo.list_account_roles(role_base.clone()).await.unwrap();
        assert_eq!(roles_first.items.len(), 1);
        assert!(!roles_first.has_previous_page && roles_first.has_next_page);
        assert!(matches!(
            roles_first.items[0].item,
            AccountRoleGrant::Group { role_oid, group_oid, .. }
            if role_oid == RoleOid::from_uuid(r_group) && group_oid == GroupOid::from_uuid(g_active)
        ));

        let roles_second = repo
            .list_account_roles(AccountRoleQuery {
                window: PageWindow {
                    after: Some(roles_first.items[0].cursor.clone()),
                    ..role_base.window.clone()
                },
                ..role_base.clone()
            })
            .await
            .unwrap();
        assert_eq!(roles_second.items.len(), 1);
        assert!(roles_second.has_previous_page && !roles_second.has_next_page);
        assert!(matches!(
            roles_second.items[0].item,
            AccountRoleGrant::Direct { role_oid, .. } if role_oid == RoleOid::from_uuid(r_direct)
        ));

        let roles_back = repo
            .list_account_roles(AccountRoleQuery {
                window: PageWindow {
                    direction: PageDirection::Backward,
                    before: Some(roles_second.items[0].cursor.clone()),
                    ..role_base.window.clone()
                },
                ..role_base
            })
            .await
            .unwrap();
        assert_eq!(roles_back.items.len(), 1);
        assert_eq!(roles_back.items[0].item.role_oid(), RoleOid::from_uuid(r_group));
        assert!(!roles_back.has_previous_page && roles_back.has_next_page);

        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), None, None)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), None, Some(AuthorizationSource::Direct))
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), None, Some(AuthorizationSource::Group))
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), Some(ResourceOid::from_uuid(orders_res)), None)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), Some(ResourceOid::from_uuid(graphql_res)), None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), Some(ResourceOid::from_uuid(disabled_res)), None)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), Some(ResourceOid::from_uuid(Uuid::new_v4())), None)
                .await
                .unwrap(),
            0
        );

        let all_perms = repo
            .list_account_permissions(AccountPermissionQuery {
                user_oid: UserOid::from_uuid(user_oid),
                resource_oid: None,
                source: None,
                order: EffectivePermissionOrder::CodeAsc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap();
        assert_eq!(
            all_perms
                .items
                .iter()
                .map(|entry| entry.item.code.as_str())
                .collect::<Vec<_>>(),
            ["orders.read", "orders.write", trusted_scope_code]
        );
        let mgmt_perm = &all_perms.items[2].item;
        assert_eq!(mgmt_perm.resource_uri, API_RESOURCE);
        assert_eq!(mgmt_perm.names[0].locale, "zh-CN");
        assert_eq!(mgmt_perm.names[0].value, "读取用户");
        assert_eq!(mgmt_perm.sources.len(), 1);
        assert!(mgmt_perm.group_sources.is_empty());

        let shared_perm = &all_perms.items[0].item;
        assert_eq!(shared_perm.resource_uri, "urn:orders:api");
        assert_eq!(shared_perm.resource_name, "Orders");
        assert_eq!(shared_perm.sources.len(), 1);
        assert_eq!(shared_perm.group_sources.len(), 1);

        let write_perm = &all_perms.items[1].item;
        assert!(write_perm.sources.is_empty());
        assert_eq!(write_perm.group_sources.len(), 1);

        for (order, expected) in [
            (
                EffectivePermissionOrder::CodeAsc,
                ["orders.read", "orders.write", trusted_scope_code],
            ),
            (
                EffectivePermissionOrder::CodeDesc,
                [trusted_scope_code, "orders.write", "orders.read"],
            ),
        ] {
            let base = AccountPermissionQuery {
                user_oid: UserOid::from_uuid(user_oid),
                resource_oid: None,
                source: None,
                order,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 2,
                },
            };
            let first = repo.list_account_permissions(base.clone()).await.unwrap();
            assert_eq!(
                first
                    .items
                    .iter()
                    .map(|entry| entry.item.code.as_str())
                    .collect::<Vec<_>>(),
                &expected[..2]
            );
            assert!(!first.has_previous_page && first.has_next_page);

            let second = repo
                .list_account_permissions(AccountPermissionQuery {
                    window: PageWindow {
                        after: Some(first.items.last().unwrap().cursor.clone()),
                        ..base.window.clone()
                    },
                    ..base.clone()
                })
                .await
                .unwrap();
            assert_eq!(
                second
                    .items
                    .iter()
                    .map(|entry| entry.item.code.as_str())
                    .collect::<Vec<_>>(),
                &expected[2..]
            );
            assert!(second.has_previous_page && !second.has_next_page);

            let back = repo
                .list_account_permissions(AccountPermissionQuery {
                    window: PageWindow {
                        direction: PageDirection::Backward,
                        before: Some(second.items[0].cursor.clone()),
                        ..base.window.clone()
                    },
                    ..base
                })
                .await
                .unwrap();
            assert_eq!(
                back.items
                    .iter()
                    .map(|entry| entry.item.code.as_str())
                    .collect::<Vec<_>>(),
                &expected[..2]
            );
            assert!(!back.has_previous_page && back.has_next_page);
        }

        sql(
            &db,
            &format!(r#"UPDATE "user" SET enabled = false WHERE id = {subject}"#),
        )
        .await;
        assert_eq!(repo.count_account_roles(UserOid::from_uuid(user_oid), None).await.unwrap(), 0);
        assert!(
            repo.list_account_roles(AccountRoleQuery {
                user_oid: UserOid::from_uuid(user_oid),
                source: None,
                order: UserRoleOrder::CreatedAtDesc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap()
            .items
            .is_empty()
        );
        assert_eq!(
            repo.count_account_permissions(UserOid::from_uuid(user_oid), None, None)
                .await
                .unwrap(),
            0
        );
        assert!(
            repo.list_account_permissions(AccountPermissionQuery {
                user_oid: UserOid::from_uuid(user_oid),
                resource_oid: None,
                source: None,
                order: EffectivePermissionOrder::CodeAsc,
                window: PageWindow {
                    direction: PageDirection::Forward,
                    after: None,
                    before: None,
                    limit: 10,
                },
            })
            .await
            .unwrap()
            .items
            .is_empty()
        );
    })
    .await;
}
