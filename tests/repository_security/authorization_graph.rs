//! Role, scope and group changes against PostgreSQL: the delegation ceiling,
//! optimistic locking and the permissions held through direct and group paths.

use identity_domain::{
    authorization::{
        AddGroupMemberTransaction, AssignUserRolesTransaction, AuthorityQueryRepository,
        AuthorizationRepositoryError, CreateGroupTransaction, CreateRoleTransaction,
        DeleteGroupTransaction, GroupOid, GroupRepository, GroupRepositoryError,
        GroupStateTransaction, LocalizedMetadata, ManagementAuthority, ManagementScope,
        RemoveGroupMemberTransaction, ResourceRepository, RoleOid, RoleRepository, ScopeOid,
        ScopeStateTransaction, SetGroupRolesTransaction, SetRolePermissionsTransaction,
        built_in_permission_oid, effective_scope_names,
    },
    user::UserOid,
};
use identity_infrastructure::database::{
    repository::authorization::{
        PgAuthorityQueryRepository, PgGroupRepository, PgResourceRepository, PgRoleRepository,
    },
    seed,
};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use uuid::Uuid;

use super::{
    client_management::{administrator, owner},
    common::isolated,
};

async fn sql(db: &DatabaseConnection, statement: &str) {
    db.execute_unprepared(statement).await.unwrap();
}

async fn scalar<T: sea_orm::TryGetable>(db: &DatabaseConnection, statement: &str) -> T {
    db.query_one_raw(Statement::from_string(
        DbBackend::Postgres,
        statement.to_owned(),
    ))
    .await
    .unwrap()
    .unwrap()
    .try_get("", "value")
    .unwrap()
}

/// Issue one credential to `user` and return its OID.
async fn issue(db: &DatabaseConnection, user: UserOid) -> Uuid {
    let oid = Uuid::new_v4();
    sql(db, &format!(
        "INSERT INTO client_authorization(oid,client_id,type,data,expires_at)
         SELECT '{oid}',id,'access_token',jsonb_build_object('user_oid','{}'),now()+interval '1 hour'
         FROM client ORDER BY id LIMIT 1",
        Uuid::from(user)
    ))
    .await;
    oid
}

async fn holds_users_read(db: &DatabaseConnection, user: UserOid) -> bool {
    PgAuthorityQueryRepository::new(db.clone())
        .find_user_permission_authority(user)
        .await
        .unwrap()
        .is_some_and(|authority| authority.authorizes(ManagementScope::UsersRead))
}

async fn holds_orders(db: &DatabaseConnection, user: UserOid) -> bool {
    let state = PgAuthorityQueryRepository::new(db.clone())
        .authorization_state(user, "urn:orders")
        .await
        .unwrap();
    effective_scope_names(&state)
        .unwrap()
        .contains("orders.read")
}

async fn withdrawn(db: &DatabaseConnection, credential: Uuid) -> bool {
    scalar(
        db,
        &format!(
            "SELECT (data->>'_authority_withdrawn' = 'true') IS TRUE AS value
             FROM client_authorization WHERE oid='{credential}'"
        ),
    )
    .await
}

async fn user(db: &DatabaseConnection, name: &str) -> UserOid {
    sql(
        db,
        &format!(
            r#"INSERT INTO "user"(oid,name,name_normalized,email,email_normalized)
            VALUES(gen_random_uuid(),'{name}','{name}','{name}@example.test','{name}@example.test')"#
        ),
    )
    .await;
    UserOid::from_uuid(
        scalar(
            db,
            &format!(r#"SELECT oid AS value FROM "user" WHERE name='{name}'"#),
        )
        .await,
    )
}

async fn role(
    repo: &PgRoleRepository,
    authority: &ManagementAuthority,
    name: &str,
) -> (RoleOid, Uuid) {
    let record = repo
        .create_role(CreateRoleTransaction {
            role_oid: RoleOid::from_uuid(Uuid::new_v4()),
            name: name.to_owned(),
            description: String::new(),
            metadata: LocalizedMetadata::single("en-US", name, ""),
            authority: authority.clone(),
        })
        .await
        .unwrap();
    (record.oid, record.version.as_uuid())
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_group_changes_stay_within_the_delegation_ceiling_and_keep_credentials() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;
        // A custom resource whose permissions nobody holds yet.
        sql(&db, "INSERT INTO resource(oid,uri,name) VALUES(gen_random_uuid(),'urn:orders','Orders');
            INSERT INTO scope(oid,resource_id,code,name,description)
              SELECT gen_random_uuid(),id,'orders.read','Read','' FROM resource WHERE uri='urn:orders'").await;
        let custom = ScopeOid::from_uuid(
            scalar(&db, "SELECT oid AS value FROM scope WHERE code='orders.read'").await,
        );
        let authority = administrator(&db, &[
            ManagementScope::RolesWrite,
            ManagementScope::ScopesWrite,
            ManagementScope::GroupsWrite,
            ManagementScope::GroupsDelete,
            ManagementScope::GroupMembersWrite,
            ManagementScope::RoleAssignmentsWrite,
        ]).await;
        let rbac = PgRoleRepository::new(db.clone());
        let groups = PgGroupRepository::new(db.clone());

        // The owner may hand out what it holds and nothing else.
        let (viewer, version) = role(&rbac, &authority, "Viewer role").await;
        let viewer_permission = built_in_permission_oid(ManagementScope::UsersRead);
        rbac.set_role_permissions(SetRolePermissionsTransaction {
            role_oid: viewer,
            scope_oids: vec![viewer_permission],
            expected_version: version,
            authority: authority.clone(),
        }).await.unwrap();
        let (orders, version) = role(&rbac, &authority, "Orders role").await;
        let refused = rbac.set_role_permissions(SetRolePermissionsTransaction {
            role_oid: orders,
            scope_oids: vec![custom],
            expected_version: version,
            authority: authority.clone(),
        }).await;
        assert!(matches!(
            refused,
            Err(AuthorizationRepositoryError::DelegationCeilingExceeded { permission })
                if permission == "orders.read"
        ));
        // The same ceiling applies to a role that already carries it.
        sql(&db, "INSERT INTO role_permission(oid,role_id,scope_id)
            SELECT gen_random_uuid(),r.id,s.id FROM role r, scope s
            WHERE r.name='Orders role' AND s.code='orders.read'").await;

        let bindings = "SELECT count(*)::bigint AS value FROM group_role";
        let seeded_bindings = scalar::<i64>(&db, bindings).await;
        let group = groups.create_group(CreateGroupTransaction {
            name: "Team".to_owned(),
            description: String::new(),
            group_oid: GroupOid::from_uuid(Uuid::new_v4()),
            names: Vec::new(),
            descriptions: Vec::new(),
            authority: authority.clone(),
        }).await.unwrap();
        let set_roles = |roles: Vec<RoleOid>, version: Uuid| {
            groups.set_group_roles(SetGroupRolesTransaction {
                group_oid: group.oid,
                role_oids: roles,
                expected_version: version,
                reason: "test".to_owned(),
                authority: authority.clone(),
            })
        };
        assert!(matches!(
            set_roles(vec![viewer, orders], group.version.as_uuid()).await,
            Err(GroupRepositoryError::DelegationCeilingExceeded { scope }) if scope == "orders.read"
        ));
        let set = set_roles(vec![viewer], group.version.as_uuid()).await.unwrap();
        assert_eq!((set.added_count, set.removed_count), (1, 0));
        assert!(matches!(
            set_roles(Vec::new(), group.version.as_uuid()).await,
            Err(GroupRepositoryError::VersionConflict { current_version })
                if current_version == set.group_version
        ));
        // An identical set changes nothing.
        let same = set_roles(vec![viewer], set.group_version).await.unwrap();
        assert_eq!(same.group_version, set.group_version);

        let member = user(&db, "member").await;
        let credential = issue(&db, member).await;
        let added = groups.add_group_member(AddGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: set.group_version,
            reason: "joined".to_owned(),
            authority: authority.clone(),
        }).await.unwrap();
        assert_eq!(added.membership.user_oid, member);
        assert!(holds_users_read(&db, member).await);

        // Permissions follow the group at once; credentials are kept.
        let disabled = groups.set_group_enabled(GroupStateTransaction {
            group_oid: group.oid,
            expected_version: added.group_version,
            authority: authority.clone(),
        }, false).await.unwrap();
        assert!(!disabled.enabled && !holds_users_read(&db, member).await);
        let enabled = groups.set_group_enabled(GroupStateTransaction {
            group_oid: group.oid,
            expected_version: disabled.version.as_uuid(),
            authority: authority.clone(),
        }, true).await.unwrap();

        let removed = groups.remove_group_member(RemoveGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: enabled.version.as_uuid(),
            authority: authority.clone(),
        }).await.unwrap();
        assert!(!removed.membership.enabled && removed.membership.revoked_at.is_some());
        assert!(!holds_users_read(&db, member).await);
        let rejoined = groups.add_group_member(AddGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: removed.group_version,
            reason: "rejoined".to_owned(),
            authority: authority.clone(),
        }).await.unwrap();
        assert_ne!(rejoined.membership.oid, removed.membership.oid);
        assert!(holds_users_read(&db, member).await);

        groups.delete_group(DeleteGroupTransaction {
            group_oid: group.oid,
            expected_version: rejoined.group_version,
            authority: authority.clone(),
        }).await.unwrap();
        assert!(!holds_users_read(&db, member).await);
        assert!(!withdrawn(&db, credential).await);
        assert!(groups.find_group(group.oid).await.unwrap().is_none());
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM user_group WHERE NOT built_in").await, 0);
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM group_membership").await, 0);
        assert_eq!(scalar::<i64>(&db, bindings).await, seeded_bindings);
        // The audit record is all that tells who lost access through the group.
        for (field, oid) in [("members", Uuid::from(member)), ("roles", Uuid::from(viewer))] {
            assert_eq!(scalar::<i64>(&db, &format!(
                "SELECT count(*)::bigint AS value FROM audit WHERE action='group_delete'
                 AND changes::text LIKE '%{field}%' AND changes::text LIKE '%{oid}%'"
            )).await, 1);
        }
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_scope_state_applies_to_holders_through_direct_and_group_paths() {
    isolated(|db| async move {
        seed::run_all(&db, &identity_infrastructure::secret::ephemeral_secret_sealer().unwrap())
            .await
            .unwrap();
        owner(&db).await;
        let direct = user(&db, "direct").await;
        let grouped = user(&db, "grouped").await;
        let dormant = user(&db, "dormant").await;
        sql(&db, "INSERT INTO resource(oid,uri,name) VALUES(gen_random_uuid(),'urn:orders','Orders');
            INSERT INTO scope(oid,resource_id,code,name,description)
              SELECT gen_random_uuid(),id,'orders.read','Read','' FROM resource WHERE uri='urn:orders';
            INSERT INTO role(oid,name,description) VALUES(gen_random_uuid(),'Orders role','');
            INSERT INTO role_permission(oid,role_id,scope_id)
              SELECT gen_random_uuid(),r.id,s.id FROM role r, scope s WHERE r.name='Orders role' AND s.code='orders.read';
            INSERT INTO user_group(oid,name,description) VALUES(gen_random_uuid(),'Live',''),(gen_random_uuid(),'Dormant','');
            UPDATE user_group SET enabled=false WHERE name='Dormant';
            INSERT INTO group_role(oid,group_id,role_id,reason)
              SELECT gen_random_uuid(),g.id,r.id,'' FROM user_group g, role r
              WHERE g.name IN ('Live','Dormant') AND r.name='Orders role';
            INSERT INTO group_membership(oid,group_id,user_id,reason)
              SELECT gen_random_uuid(),g.id,u.id,'' FROM user_group g JOIN \"user\" u
                ON (g.name,u.name) IN (('Live','grouped'),('Dormant','dormant'));").await;
        let authority = administrator(&db, &[
            ManagementScope::ScopesWrite,
            ManagementScope::RoleAssignmentsWrite,
        ]).await;
        let roles = PgRoleRepository::new(db.clone());
        let resources = PgResourceRepository::new(db.clone());
        // The owner does not hold the custom permission, so assigning is refused.
        let assign = roles.assign_user_roles(AssignUserRolesTransaction {
            user_oid: direct,
            role_oids: vec![RoleOid::from_uuid(scalar(&db, "SELECT oid AS value FROM role WHERE name='Orders role'").await)],
            expected_user_version: scalar(&db, "SELECT version AS value FROM \"user\" WHERE name='direct'").await,
            reason: "test".to_owned(),
            authority: authority.clone(),
        }).await;
        assert!(matches!(assign, Err(AuthorizationRepositoryError::DelegationCeilingExceeded { .. })));
        sql(&db, "INSERT INTO user_role(oid,user_id,role_id,reason)
            SELECT gen_random_uuid(),u.id,r.id,'' FROM \"user\" u, role r
            WHERE u.name='direct' AND r.name='Orders role'").await;
        let credentials = [
            issue(&db, direct).await,
            issue(&db, grouped).await,
            issue(&db, dormant).await,
        ];
        let scope = ScopeOid::from_uuid(scalar(&db, "SELECT oid AS value FROM scope WHERE code='orders.read'").await);
        let disabled = resources.set_scope_enabled(ScopeStateTransaction {
            scope_oid: scope,
            expected_version: scalar(&db, "SELECT version AS value FROM scope WHERE code='orders.read'").await,
            authority: authority.clone(),
        }, false).await.unwrap();
        for holder in [direct, grouped, dormant] {
            assert!(!holds_orders(&db, holder).await);
        }
        resources.set_scope_enabled(ScopeStateTransaction {
            scope_oid: scope,
            expected_version: disabled.version,
            authority,
        }, true).await.unwrap_err();
        sql(&db, "UPDATE scope SET enabled=true WHERE code='orders.read'").await;
        assert_eq!(
            [
                holds_orders(&db, direct).await,
                holds_orders(&db, grouped).await,
                holds_orders(&db, dormant).await,
            ],
            [true, true, false],
            "a disabled group grants nothing"
        );
        for credential in credentials {
            assert!(!withdrawn(&db, credential).await);
        }
    }).await;
}
