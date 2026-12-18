//! Entity aliases for the current persistence schema.

pub use super::audit::Entity as Audit;
pub use super::authentication_challenge::Entity as AuthenticationChallenge;
pub use super::client::Entity as Client;
pub use super::client_authorization::Entity as ClientAuthorization;
pub use super::client_openid_connect::Entity as ClientOpenIdConnect;
pub use super::client_openid_connect_cors_origin::Entity as ClientOpenIdConnectCorsOrigin;
pub use super::client_openid_connect_credential::Entity as ClientOpenIdConnectCredential;
pub use super::client_openid_connect_platform::Entity as ClientOpenIdConnectPlatform;
pub use super::client_scope::Entity as ClientScope;
pub use super::group_membership::Entity as GroupMembership;
pub use super::group_role::Entity as GroupRole;
pub use super::key::Entity as Key;
pub use super::key_jwk::Entity as KeyJwk;
pub use super::login::Entity as Login;
pub use super::scope::Entity as Scope;
pub use super::secret::Entity as Secret;
pub use super::session::Entity as Session;
pub use super::setting::Entity as Setting;
pub use super::user::Entity as User;
pub use super::user_credential::Entity as UserCredential;
pub use super::user_group::Entity as UserGroup;
