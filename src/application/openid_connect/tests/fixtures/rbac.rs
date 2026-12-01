//! Canonical business-resource fixtures for token tests.
//!
//! Protocol scopes are global (`resource_id IS NULL`). Custom API scopes belong
//! to exactly one resource. A client ceiling is expressed per resource, so a
//! code in another resource never authorizes the target audience. RBAC state is
//! built from the same canonical scope rows a real repository would project.

use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

use identity_domain::{
    authorization::{
        ClientScopeAuthority, ManagementAuthorityRepository, ManagementRepositoryError,
        ManagementScope, UserPermissionAuthority,
    },
    client::model::ClientOid,
    client_authorization::AccessTokenPrincipal,
    openid_connect::resource::{
        OAuthResource, OAuthResourceRepository, OAuthResourceRepositoryError,
    },
    rbac::{
        RbacAuthorizationError, RbacAuthorizationRepository, RbacAuthorizationState,
        RbacResourceState, ResourceOid, ResourcePermission, ResourcePermissionOid, Role, RoleOid,
        RolePermission, RolePermissionOid, STANDARD_OIDC_SCOPES, UserRole, UserRoleOid,
    },
    user::UserOid,
};
use jiff::Timestamp;

/// `(client, resource, scopes, granted to the client itself)`.
type ClientCeiling = (ClientOid, String, Vec<String>, bool);

/// Resource catalog plus exact per-resource client ceilings.
pub(in crate::openid_connect) struct TestOAuthResources {
    resources: Mutex<Vec<OAuthResource>>,
    client_scopes: Mutex<Vec<ClientCeiling>>,
}

impl TestOAuthResources {
    pub(in crate::openid_connect) fn new(resources: Vec<OAuthResource>) -> Self {
        Self {
            resources: Mutex::new(resources),
            client_scopes: Mutex::new(Vec::new()),
        }
    }

    pub(in crate::openid_connect) fn shared(resources: Vec<OAuthResource>) -> Arc<Self> {
        Arc::new(Self::new(resources))
    }

    pub(in crate::openid_connect) fn set_resource_enabled(&self, uri: &str, enabled: bool) {
        for resource in self.resources.lock().unwrap().iter_mut() {
            if resource.uri == uri {
                resource.enabled = enabled;
            }
        }
    }

    pub(in crate::openid_connect) fn replace_client_ceiling(
        &self,
        client: ClientOid,
        resource_uri: &str,
        scopes: &[&str],
    ) {
        let mut all = self.client_scopes.lock().unwrap();
        all.retain(|(candidate, uri, _, _)| !(*candidate == client && uri == resource_uri));
        all.push((
            client,
            resource_uri.to_owned(),
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            true,
        ));
    }

    pub(in crate::openid_connect) fn with_client_ceiling(
        self,
        client: ClientOid,
        resource_uri: &str,
        scopes: &[&str],
    ) -> Self {
        self.push_ceiling(client, resource_uri, scopes, true)
    }

    /// Rows that bound user-delegated requests but are not granted to the
    /// client itself.
    pub(in crate::openid_connect) fn with_delegated_client_ceiling(
        self,
        client: ClientOid,
        resource_uri: &str,
        scopes: &[&str],
    ) -> Self {
        self.push_ceiling(client, resource_uri, scopes, false)
    }

    fn push_ceiling(
        self,
        client: ClientOid,
        resource_uri: &str,
        scopes: &[&str],
        client_granted: bool,
    ) -> Self {
        self.client_scopes.lock().unwrap().push((
            client,
            resource_uri.to_owned(),
            scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            client_granted,
        ));
        self
    }
}

#[async_trait::async_trait]
impl OAuthResourceRepository for TestOAuthResources {
    async fn find_by_uri(
        &self,
        uri: &str,
    ) -> Result<Option<OAuthResource>, OAuthResourceRepositoryError> {
        Ok(self
            .resources
            .lock()
            .unwrap()
            .iter()
            .find(|resource| resource.uri == uri)
            .cloned())
    }

    async fn client_scope_codes(
        &self,
        client: ClientOid,
        resource_uri: &str,
        principal: AccessTokenPrincipal,
    ) -> Result<Option<Vec<String>>, OAuthResourceRepositoryError> {
        if self
            .resources
            .lock()
            .unwrap()
            .iter()
            .any(|resource| resource.uri == resource_uri && !resource.enabled)
        {
            return Ok(Some(Vec::new()));
        }
        let client_scopes = self.client_scopes.lock().unwrap();
        let mut rows = client_scopes
            .iter()
            .filter(|(candidate, uri, _, _)| *candidate == client && uri.as_str() == resource_uri)
            .peekable();
        if rows.peek().is_none() {
            return Ok(None);
        }
        Ok(Some(
            rows.filter(|(_, _, _, granted)| *granted || principal == AccessTokenPrincipal::User)
                .flat_map(|(_, _, scopes, _)| scopes.iter().cloned())
                .collect(),
        ))
    }

    async fn client_protocol_scope_codes(
        &self,
        client: ClientOid,
    ) -> Result<Option<Vec<String>>, OAuthResourceRepositoryError> {
        let client_scopes = self.client_scopes.lock().unwrap();
        if !client_scopes
            .iter()
            .any(|(candidate, _, _, _)| *candidate == client)
        {
            return Ok(None);
        }
        let mut protocol = BTreeSet::new();
        for (candidate, _, scopes, _) in client_scopes.iter() {
            if *candidate == client {
                protocol.extend(
                    scopes
                        .iter()
                        .filter(|scope| STANDARD_OIDC_SCOPES.contains(&scope.as_str()))
                        .cloned(),
                );
            }
        }
        Ok(Some(protocol.into_iter().collect()))
    }
}

pub(in crate::openid_connect) struct TestManagementAuthorityRepository {
    permissions: Mutex<BTreeSet<ManagementScope>>,
}

impl TestManagementAuthorityRepository {
    pub(in crate::openid_connect) fn shared(scopes: &[ManagementScope]) -> Arc<Self> {
        Arc::new(Self {
            permissions: Mutex::new(scopes.iter().copied().collect()),
        })
    }

    pub(in crate::openid_connect) fn set_permissions(&self, scopes: &[ManagementScope]) {
        *self.permissions.lock().unwrap() = scopes.iter().copied().collect();
    }
}

#[async_trait::async_trait]
impl ManagementAuthorityRepository for TestManagementAuthorityRepository {
    async fn find_user_permission_authority(
        &self,
        user_oid: UserOid,
    ) -> Result<Option<UserPermissionAuthority>, ManagementRepositoryError> {
        Ok(Some(UserPermissionAuthority {
            user_oid,
            permissions: self.permissions.lock().unwrap().clone(),
        }))
    }

    async fn find_client_scope_authority(
        &self,
        client_oid: ClientOid,
    ) -> Result<Option<ClientScopeAuthority>, ManagementRepositoryError> {
        Ok(Some(ClientScopeAuthority {
            client_oid,
            permissions: self.permissions.lock().unwrap().clone(),
        }))
    }
}

/// In-memory authoritative RBAC state.
pub(in crate::openid_connect) struct TestRbacRepository {
    states: Mutex<Vec<RbacAuthorizationState>>,
}

impl TestRbacRepository {
    pub(in crate::openid_connect) fn new(states: Vec<RbacAuthorizationState>) -> Self {
        Self {
            states: Mutex::new(states),
        }
    }

    pub(in crate::openid_connect) fn shared(states: Vec<RbacAuthorizationState>) -> Arc<Self> {
        Arc::new(Self::new(states))
    }

    /// Enable or disable every role, as an administrator would.
    pub(in crate::openid_connect) fn set_roles_enabled(&self, enabled: bool) {
        for state in self.states.lock().unwrap().iter_mut() {
            for role in &mut state.roles {
                role.enabled = enabled;
            }
        }
    }
}

#[async_trait::async_trait]
impl RbacAuthorizationRepository for TestRbacRepository {
    async fn resource_state(
        &self,
        resource_uri: &str,
    ) -> Result<RbacResourceState, RbacAuthorizationError> {
        self.states
            .lock()
            .unwrap()
            .iter()
            .find(|state| state.resource.resource_uri == resource_uri)
            .map(|state| state.resource.clone())
            .ok_or(RbacAuthorizationError::ResourceNotFound)
    }

    async fn authorization_state(
        &self,
        user: UserOid,
        resource_uri: &str,
    ) -> Result<RbacAuthorizationState, RbacAuthorizationError> {
        self.states
            .lock()
            .unwrap()
            .iter()
            .find(|state| state.resource.resource_uri == resource_uri && state.user_oid == user)
            .cloned()
            .ok_or(RbacAuthorizationError::UserNotFound)
    }
}

/// Build one enabled business resource whose canonical scope rows are exactly
/// `codes`. These are the only API scopes the resource can own.
pub(in crate::openid_connect) fn business_resource(uri: &str, codes: &[&str]) -> RbacResourceState {
    let now = Timestamp::now();
    let resource_oid = ResourceOid::new();
    let permissions = codes
        .iter()
        .map(|code| {
            ResourcePermission::new(ResourcePermissionOid::new(), resource_oid, *code, None, now)
                .expect("test permission code")
        })
        .collect::<Vec<_>>();
    RbacResourceState {
        resource_oid,
        resource_uri: uri.to_owned(),
        enabled: true,
        accepted_scopes: codes.iter().map(|code| (*code).to_owned()).collect(),
        permissions,
    }
}

/// Human state with one direct role granting every permission of `resource`.
pub(in crate::openid_connect) fn delegated_user_state(
    resource: &RbacResourceState,
    user: UserOid,
) -> RbacAuthorizationState {
    let now = Timestamp::now();
    let role = Role::new(RoleOid::new(), "Business reader", "", now).expect("test role");
    let binding = UserRole::new(UserRoleOid::new(), user, role.oid, None, "test grant", now)
        .expect("test binding");
    let memberships = resource
        .permissions
        .iter()
        .map(|permission| RolePermission {
            oid: RolePermissionOid::new(),
            role_oid: role.oid,
            permission_oid: permission.oid,
            created_at: now,
        })
        .collect();
    RbacAuthorizationState {
        resource: resource.clone(),
        user_oid: user,
        user_enabled: true,
        user_locked: false,
        bindings: vec![binding],
        group_paths: Vec::new(),
        roles: vec![role],
        memberships,
    }
}

/// OAuth resource projection for one of the canonical business resources.
pub(in crate::openid_connect) fn oauth_resource(uri: &str, codes: &[&str]) -> OAuthResource {
    OAuthResource {
        uri: uri.to_owned(),
        scopes: codes.iter().map(|code| (*code).to_owned()).collect(),
        enabled: true,
    }
}
