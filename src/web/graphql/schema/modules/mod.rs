use async_graphql::MergedObject;

use self::{
    account::{AccountMutation, AccountQuery},
    audit::AuditQuery,
    authorization::AuthorizationQuery,
    client::{ClientMutation, ClientQuery},
    email::{EmailMutation, EmailQuery},
    group::{GroupMutation, GroupQuery},
    instance::InstanceQuery,
    key::{KeyMutation, KeyQuery},
    node::NodeQuery,
    pseudonym::PseudonymMutation,
    resource::{ResourceMutation, ResourceQuery},
    role::{RoleMutation, RoleQuery},
    scope::{ClientScopeMutation, ScopeMutation, ScopeQuery},
    security::{SecurityMutation, SecurityQuery},
    session::{SessionMutation, SessionQuery},
    setting::{SettingMutation, SettingQuery},
    user::{UserManagementMutation, UserManagementQuery},
};

pub(super) mod account;
mod audit;
mod authorization;
mod client;
mod email;
mod group;
mod instance;
mod key;
mod localized;
mod node;
mod pseudonym;
mod relation;
mod resource;
mod role;
mod scope;
mod security;
mod session;
mod setting;
mod user;

/// Flat self-service and management query root. Each functional module
/// contributes its own business field; there is no `viewer` wrapper and no
/// `management` namespace.
#[derive(MergedObject, Default)]
pub(crate) struct QueryRoot(
    AccountQuery,
    SecurityQuery,
    SessionQuery,
    NodeQuery,
    InstanceQuery,
    AuthorizationQuery,
    GroupQuery,
    UserManagementQuery,
    ResourceQuery,
    ScopeQuery,
    RoleQuery,
    ClientQuery,
    SettingQuery,
    EmailQuery,
    KeyQuery,
    AuditQuery,
);

#[derive(MergedObject, Default)]
pub(crate) struct MutationRoot(
    AccountMutation,
    SecurityMutation,
    SessionMutation,
    UserManagementMutation,
    GroupMutation,
    ResourceMutation,
    ScopeMutation,
    RoleMutation,
    ClientMutation,
    ClientScopeMutation,
    SettingMutation,
    EmailMutation,
    KeyMutation,
    PseudonymMutation,
);
