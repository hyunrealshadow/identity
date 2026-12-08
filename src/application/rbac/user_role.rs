//! User-role binding and effective-permission query commands and page aliases.

pub use identity_domain::authorization::{
    AccountPermission, AccountRoleGrant, AuthorizationSource, EffectiveGroupSource,
    EffectivePermission, EffectivePermissionOrder, EffectivePermissionSource, InheritedUserRole,
    UserRole, UserRoleGrant, UserRoleMutationResult, UserRoleOrder,
};
use identity_domain::{
    authorization::{ResourceOid, RoleOid},
    user::UserOid,
};
use uuid::Uuid;

use crate::pagination::{Cursor, Page, PageInput, PageItem, VersionedPage, cursor_kind};

#[derive(Debug, Clone)]
pub struct EffectivePermissionPageRequest {
    pub user_oid: UserOid,
    pub resource_oid: ResourceOid,
    /// `None` lists permissions from every source.
    pub source: Option<AuthorizationSource>,
    pub order: EffectivePermissionOrder,
    pub page: PageInput,
}

pub type EffectivePermissionPageItem =
    PageItem<EffectivePermission, Cursor<cursor_kind::EffectivePermission>>;
pub type EffectivePermissionPage =
    VersionedPage<Page<EffectivePermission, Cursor<cursor_kind::EffectivePermission>>, Uuid>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRolePageRequest {
    pub user_oid: UserOid,
    /// `None` lists direct assignments and inherited roles together.
    pub source: Option<AuthorizationSource>,
    pub enabled: Option<bool>,
    pub order: UserRoleOrder,
    pub page: PageInput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleUserPageRequest {
    pub role_oid: RoleOid,
    pub enabled: Option<bool>,
    pub order: UserRoleOrder,
    pub page: PageInput,
}

pub type UserRolePageItem = PageItem<UserRole, Cursor<cursor_kind::UserRole>>;
pub type UserRoleGrantPageItem = PageItem<UserRoleGrant, Cursor<cursor_kind::UserRoleGrant>>;
pub type UserRoleGrantPage =
    VersionedPage<Page<UserRoleGrant, Cursor<cursor_kind::UserRoleGrant>>, Uuid>;
pub type UserRolePage = VersionedPage<Page<UserRole, Cursor<cursor_kind::UserRole>>, Option<Uuid>>;

#[derive(Debug, Clone)]
pub struct AssignUserRolesCommand {
    pub user_oid: UserOid,
    pub role_oids: Vec<RoleOid>,
    pub expected_user_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RevokeUserRolesCommand {
    pub user_oid: UserOid,
    pub role_oids: Vec<RoleOid>,
    pub expected_user_version: Uuid,
    pub reason: String,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRolePageRequest {
    pub user_oid: UserOid,
    pub source: Option<AuthorizationSource>,
    pub order: UserRoleOrder,
    pub page: PageInput,
}

pub type AccountRolePageItem = PageItem<AccountRoleGrant, Cursor<cursor_kind::AccountRole>>;
pub type AccountRolePage = Page<AccountRoleGrant, Cursor<cursor_kind::AccountRole>>;

#[derive(Debug, Clone)]
pub struct AccountPermissionPageRequest {
    pub user_oid: UserOid,
    pub resource_oid: Option<ResourceOid>,
    pub source: Option<AuthorizationSource>,
    pub order: EffectivePermissionOrder,
    pub page: PageInput,
}

pub type AccountPermissionPageItem =
    PageItem<AccountPermission, Cursor<cursor_kind::AccountPermission>>;
pub type AccountPermissionPage = Page<AccountPermission, Cursor<cursor_kind::AccountPermission>>;

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::{RoleUserPageRequest, UserRoleOrder, UserRolePageRequest};
    use crate::{
        domain::{authorization::RoleOid, user::UserOid},
        pagination::{PageInput, json_filter_fingerprint},
    };

    fn user_request(user_oid: UserOid, enabled: Option<bool>) -> UserRolePageRequest {
        UserRolePageRequest {
            user_oid,
            source: None,
            enabled,
            order: UserRoleOrder::CreatedAtDesc,
            page: PageInput {
                first: Some(20),
                ..Default::default()
            },
        }
    }

    fn role_request(role_oid: RoleOid, enabled: Option<bool>) -> RoleUserPageRequest {
        RoleUserPageRequest {
            role_oid,
            enabled,
            order: UserRoleOrder::CreatedAtDesc,
            page: PageInput {
                first: Some(20),
                ..Default::default()
            },
        }
    }

    #[test]
    fn binding_cursor_fingerprints_are_bound_to_the_requested_target_and_filter() {
        let user_oid = UserOid::generate();
        let role_oid = RoleOid::from_uuid(Uuid::new_v4());
        let user_page = user_request(user_oid, None);
        let role_page = role_request(role_oid, None);
        let order = UserRoleOrder::CreatedAtDesc;

        let user_fingerprint = json_filter_fingerprint(&(
            order.as_u8(),
            Some(user_page.user_oid.as_uuid()),
            None::<Uuid>,
            user_page.enabled,
        ));
        let role_fingerprint = json_filter_fingerprint(&(
            order.as_u8(),
            None::<Uuid>,
            Some(role_page.role_oid.as_uuid()),
            role_page.enabled,
        ));
        let user_disabled_fingerprint = json_filter_fingerprint(&(
            order.as_u8(),
            Some(user_oid.as_uuid()),
            None::<Uuid>,
            Some(false),
        ));

        assert_ne!(user_fingerprint, role_fingerprint);
        assert_ne!(user_fingerprint, user_disabled_fingerprint);
    }
}
