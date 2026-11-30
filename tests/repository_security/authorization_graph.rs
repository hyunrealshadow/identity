//! Role, scope and group changes against PostgreSQL: the delegation ceiling,
//! optimistic locking and permanent withdrawal through direct and group paths.

use identity_application::{
    authorization::ManagementAuthority,
    rbac::{
        AddGroupMemberTransaction, AssignUserRolesTransaction, CreateGroupTransaction,
        CreateRoleTransaction, DeleteGroupTransaction, GroupManagementRepository,
        GroupManagementRepositoryError, GroupStateTransaction, RbacManagementRepository,
        RbacManagementRepositoryError, RemoveGroupMemberTransaction, ScopeOid,
        ScopeStateTransaction, SetGroupRolesTransaction, SetRolePermissionsTransaction,
    },
};
use identity_domain::{
    authorization::ManagementScope,
    rbac::{GroupOid, LocalizedMetadata, RoleOid, built_in_permission_oid},
    user::UserOid,
};
use identity_infrastructure::database::{
    repository::{
        group_management::GroupManagementRepositoryImpl,
        rbac_management::RbacManagementRepositoryImpl,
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
    UserOid(
        scalar(
            db,
            &format!(r#"SELECT oid AS value FROM "user" WHERE name='{name}'"#),
        )
        .await,
    )
}

async fn role(
    repo: &RbacManagementRepositoryImpl,
    authority: &ManagementAuthority,
    name: &str,
) -> (RoleOid, Uuid) {
    let record = repo
        .create_role(CreateRoleTransaction {
            role_oid: RoleOid(Uuid::new_v4()),
            name: name.to_owned(),
            description: String::new(),
            metadata: LocalizedMetadata::single("en-US", name, ""),
            authority: authority.clone(),
        })
        .await
        .unwrap();
    (record.oid, record.version)
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_group_changes_stay_within_the_delegation_ceiling_and_withdraw_members() {
    isolated(|db| async move {
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        // A custom resource whose permissions nobody holds yet.
        sql(&db, "INSERT INTO resource(oid,uri,name) VALUES(gen_random_uuid(),'urn:orders','Orders');
            INSERT INTO scope(oid,resource_id,code,name,description)
              SELECT gen_random_uuid(),oid,'orders.read','Read','' FROM resource WHERE uri='urn:orders'").await;
        let custom = ScopeOid(scalar(&db, "SELECT oid AS value FROM scope WHERE code='orders.read'").await);
        let authority = administrator(&db, &[
            ManagementScope::RolesWrite,
            ManagementScope::ScopesWrite,
            ManagementScope::GroupsWrite,
            ManagementScope::GroupsDelete,
            ManagementScope::GroupMembersWrite,
            ManagementScope::RoleAssignmentsWrite,
        ]).await;
        let rbac = RbacManagementRepositoryImpl::new(db.clone());
        let groups = GroupManagementRepositoryImpl::new(db.clone());

        // The owner may hand out what it holds and nothing else.
        let (viewer, version) = role(&rbac, &authority, "Viewer role").await;
        let viewer_permission = ScopeOid(built_in_permission_oid(ManagementScope::UsersRead).0);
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
            Err(RbacManagementRepositoryError::DelegationCeilingExceeded { permission })
                if permission == "orders.read"
        ));
        // The same ceiling applies to a role that already carries it.
        sql(&db, "INSERT INTO role_permission(oid,role_id,scope_id)
            SELECT gen_random_uuid(),r.id,s.id FROM role r, scope s
            WHERE r.name='Orders role' AND s.code='orders.read'").await;

        let group = groups.create_group(CreateGroupTransaction {
            name: "Team".to_owned(),
            description: String::new(),
            group_oid: GroupOid(Uuid::new_v4()),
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
            set_roles(vec![viewer, orders], group.version).await,
            Err(GroupManagementRepositoryError::DelegationCeilingExceeded { scope }) if scope == "orders.read"
        ));
        let set = set_roles(vec![viewer], group.version).await.unwrap();
        assert_eq!((set.added_count, set.removed_count), (1, 0));
        assert!(matches!(
            set_roles(Vec::new(), group.version).await,
            Err(GroupManagementRepositoryError::VersionConflict { current_version })
                if current_version == set.group_version
        ));
        // An identical set changes nothing.
        let same = set_roles(vec![viewer], set.group_version).await.unwrap();
        assert_eq!(same.group_version, set.group_version);

        let member = user(&db, "member").await;
        let outsider = user(&db, "outsider").await;
        let before_joining = issue(&db, member).await;
        let untouched = issue(&db, outsider).await;
        let added = groups.add_group_member(AddGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: set.group_version,
            reason: "joined".to_owned(),
            authority: authority.clone(),
        }).await.unwrap();
        assert_eq!(added.membership.user_oid, member);
        assert!(withdrawn(&db, before_joining).await);

        // A group state change reaches its members, and only them.
        let credential = issue(&db, member).await;
        let disabled = groups.set_group_enabled(GroupStateTransaction {
            group_oid: group.oid,
            expected_version: added.group_version,
            authority: authority.clone(),
        }, false).await.unwrap();
        assert!(!disabled.enabled && withdrawn(&db, credential).await);
        let enabled = groups.set_group_enabled(GroupStateTransaction {
            group_oid: group.oid,
            expected_version: disabled.version,
            authority: authority.clone(),
        }, true).await.unwrap();

        let removed = groups.remove_group_member(RemoveGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: enabled.version,
            authority: authority.clone(),
        }).await.unwrap();
        assert!(!removed.membership.enabled && removed.membership.revoked_at.is_some());
        let rejoined = groups.add_group_member(AddGroupMemberTransaction {
            group_oid: group.oid,
            user_oid: member,
            expected_version: removed.group_version,
            reason: "rejoined".to_owned(),
            authority: authority.clone(),
        }).await.unwrap();
        assert_ne!(rejoined.membership.oid, removed.membership.oid);

        let credential = issue(&db, member).await;
        groups.delete_group(DeleteGroupTransaction {
            group_oid: group.oid,
            expected_version: rejoined.group_version,
            authority: authority.clone(),
        }).await.unwrap();
        assert!(withdrawn(&db, credential).await);
        assert!(!withdrawn(&db, untouched).await);
        assert!(groups.find_group(group.oid).await.unwrap().is_none());
        assert_eq!(scalar::<i64>(&db, "SELECT count(*)::bigint AS value FROM group_membership
            WHERE enabled OR revoked_at IS NULL").await, 0);
    }).await;
}

#[tokio::test]
#[ignore = "requires explicitly configured PostgreSQL test database"]
async fn postgres_scope_state_withdraws_holders_through_direct_and_group_paths() {
    isolated(|db| async move {
        seed::run_all(&db).await.unwrap();
        owner(&db).await;
        let direct = user(&db, "direct").await;
        let grouped = user(&db, "grouped").await;
        let dormant = user(&db, "dormant").await;
        sql(&db, "INSERT INTO resource(oid,uri,name) VALUES(gen_random_uuid(),'urn:orders','Orders');
            INSERT INTO scope(oid,resource_id,code,name,description)
              SELECT gen_random_uuid(),oid,'orders.read','Read','' FROM resource WHERE uri='urn:orders';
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
        let rbac = RbacManagementRepositoryImpl::new(db.clone());
        // The owner does not hold the custom permission, so assigning is refused.
        let assign = rbac.assign_user_roles(AssignUserRolesTransaction {
            user_oid: direct,
            role_oids: vec![RoleOid(scalar(&db, "SELECT oid AS value FROM role WHERE name='Orders role'").await)],
            expected_user_version: scalar(&db, "SELECT version AS value FROM \"user\" WHERE name='direct'").await,
            reason: "test".to_owned(),
            authority: authority.clone(),
        }).await;
        assert!(matches!(assign, Err(RbacManagementRepositoryError::DelegationCeilingExceeded { .. })));
        sql(&db, "INSERT INTO user_role(oid,user_id,role_id,reason)
            SELECT gen_random_uuid(),u.id,r.id,'' FROM \"user\" u, role r
            WHERE u.name='direct' AND r.name='Orders role'").await;
        let credentials = [
            issue(&db, direct).await,
            issue(&db, grouped).await,
            issue(&db, dormant).await,
        ];
        let scope = ScopeOid(scalar(&db, "SELECT oid AS value FROM scope WHERE code='orders.read'").await);
        rbac.set_scope_enabled(ScopeStateTransaction {
            scope_oid: scope,
            expected_version: scalar(&db, "SELECT version AS value FROM scope WHERE code='orders.read'").await,
            authority,
        }, false).await.unwrap();
        let mut states = Vec::new();
        for credential in credentials {
            states.push(withdrawn(&db, credential).await);
        }
        assert_eq!(states, [true, true, false], "a disabled group grants nothing");
    }).await;
}
