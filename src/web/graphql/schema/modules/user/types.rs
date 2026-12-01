use crate::graphql::schema::scalar::DateTime;
use async_graphql::{
    Context, Enum, ID, InputObject, MaybeUndefined, Object, Result as GraphqlResult,
};
use identity_application::{
    error::codes::user_management,
    user::management::{UserFilter as ManagementFilter, UserOrder as ManagementOrder},
};
use identity_domain::{
    authorization::ManagementScope,
    user::{User, repository::UserProfilePatch},
};
use uuid::Uuid;

use super::{
    super::{
        account,
        account::{UserNode, UserProfilePatchInput},
    },
    access::ensure_user_management_read,
};
use crate::graphql::schema::{
    access::access, error::app_error, global_id::user_global_id, management_guard::ManagementGuard,
};

/// Stable user-management ordering. Explicit SDL names keep consumers and the
/// persisted cursor contract independent from Rust identifier conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
#[graphql(remote = "ManagementOrder")]
pub(super) enum UserOrder {
    #[graphql(name = "CREATED_AT_ASC")]
    CreatedAtAsc,
    #[graphql(name = "CREATED_AT_DESC")]
    CreatedAtDesc,
    #[graphql(name = "USERNAME_ASC")]
    UsernameAsc,
    #[graphql(name = "USERNAME_DESC")]
    UsernameDesc,
}

impl UserOrder {
    pub(super) const fn default_order() -> Self {
        Self::CreatedAtDesc
    }
}

#[derive(Clone, Default, InputObject)]
pub(super) struct UserFilter {
    #[graphql(validator(chars_max_length = 255))]
    pub query: Option<String>,
    #[graphql(validator(chars_max_length = 64))]
    pub username: Option<String>,
    #[graphql(validator(chars_max_length = 320))]
    pub email: Option<String>,
    pub enabled: Option<bool>,
    pub locked: Option<bool>,
    pub created_from: Option<DateTime>,
    pub created_before: Option<DateTime>,
}

impl From<UserFilter> for ManagementFilter {
    fn from(filter: UserFilter) -> Self {
        Self {
            query: filter.query,
            username: filter.username,
            email: filter.email,
            enabled: filter.enabled,
            locked: filter.locked,
            created_from: filter.created_from.map(Into::into),
            created_before: filter.created_before.map(Into::into),
        }
    }
}

/// Convert an optional profile patch, reporting an unknown theme on its field.
pub(super) fn profile_patch(
    ctx: &Context<'_>,
    profile: Option<UserProfilePatchInput>,
) -> GraphqlResult<UserProfilePatch> {
    profile.unwrap_or_default().into_patch().map_err(|_| {
        app_error(
            ctx,
            user_management::error::ValidationFailed::new()
                .with_field_error("theme", user_management::error::InvalidTheme),
        )
    })
}

async fn payload_user<'a>(
    ctx: &Context<'_>,
    user: &'a Option<UserNode>,
) -> GraphqlResult<Option<&'a UserNode>> {
    let Some(user) = user.as_ref() else {
        return Ok(None);
    };
    ensure_user_management_read(ctx, user.oid()).await?;
    Ok(Some(user))
}

#[derive(Clone, InputObject)]
pub(super) struct CreateUserInput {
    #[graphql(validator(chars_min_length = 3, chars_max_length = 64))]
    pub username: String,
    #[graphql(validator(chars_max_length = 320))]
    pub email: String,
    /// The initial password. Leave it out and set `sendInvitation` to let
    /// the user choose their own.
    #[graphql(secret, validator(chars_max_length = 1024))]
    pub password: Option<String>,
    /// Email the user a link to set their first password instead of setting
    /// one now. Needs email delivery.
    #[graphql(default)]
    pub send_invitation: bool,
    pub profile: Option<UserProfilePatchInput>,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(super) struct UpdateUserInput {
    pub id: ID,
    #[graphql(validator(chars_min_length = 3, chars_max_length = 64))]
    pub username: MaybeUndefined<String>,
    #[graphql(validator(chars_max_length = 320))]
    pub email: MaybeUndefined<String>,
    /// Mark the email address verified or unverified. Without it, a changed
    /// address becomes unverified.
    pub email_verified: Option<bool>,
    /// Replace what the next sign-in must complete; an empty list clears it.
    /// Omitted, the current actions are kept.
    #[graphql(validator(max_items = 16))]
    pub required_actions: Option<Vec<account::UserRequiredAction>>,
    pub profile: Option<UserProfilePatchInput>,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(super) struct UserStateInput {
    pub id: ID,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

#[derive(Clone, InputObject)]
pub(super) struct UnlockUserInput {
    pub id: ID,
    pub expected_version: Uuid,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(super) fn normalize_reason(reason: &str) -> Option<String> {
    let reason = reason.trim();
    if reason.chars().count() > 1000 {
        None
    } else {
        Some(reason.to_owned())
    }
}

pub(super) fn optional_identifier(
    value: MaybeUndefined<String>,
) -> Result<Option<String>, InvalidNullIdentifier> {
    match value {
        MaybeUndefined::Undefined => Ok(None),
        MaybeUndefined::Null => Err(InvalidNullIdentifier),
        MaybeUndefined::Value(value) => Ok(Some(value)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InvalidNullIdentifier;

pub(super) struct CreateUserPayload {
    user_id: ID,
    version: Uuid,
    user: Option<UserNode>,
    client_mutation_id: Option<String>,
}

impl CreateUserPayload {
    pub(super) fn new(user: User, client_mutation_id: Option<String>) -> Self {
        let version = user.version;
        Self {
            user_id: user_global_id(user.oid),
            version,
            user: Some(UserNode::managed(user)),
            client_mutation_id,
        }
    }
}

#[Object(name = "CreateUserPayload")]
impl CreateUserPayload {
    async fn user_id(&self) -> &ID {
        &self.user_id
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    #[graphql(directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)))]
    async fn user(&self, ctx: &Context<'_>) -> GraphqlResult<Option<&UserNode>> {
        payload_user(ctx, &self.user).await
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(super) struct UpdateUserPayload {
    user_id: ID,
    version: Uuid,
    user: Option<UserNode>,
    client_mutation_id: Option<String>,
}

impl UpdateUserPayload {
    pub(super) fn new(user: User, client_mutation_id: Option<String>) -> Self {
        let version = user.version;
        Self {
            user_id: user_global_id(user.oid),
            version,
            user: Some(UserNode::managed(user)),
            client_mutation_id,
        }
    }
}

#[Object(name = "UpdateUserPayload")]
impl UpdateUserPayload {
    async fn user_id(&self) -> &ID {
        &self.user_id
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    #[graphql(directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)))]
    async fn user(&self, ctx: &Context<'_>) -> GraphqlResult<Option<&UserNode>> {
        payload_user(ctx, &self.user).await
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

pub(super) struct UserStatePayload {
    user_id: ID,
    version: Uuid,
    user: Option<UserNode>,
    client_mutation_id: Option<String>,
}

impl UserStatePayload {
    pub(super) fn new(user: User, client_mutation_id: Option<String>) -> Self {
        let version = user.version;
        Self {
            user_id: user_global_id(user.oid),
            version,
            user: Some(UserNode::managed(user)),
            client_mutation_id,
        }
    }
}

#[Object(name = "UserStatePayload")]
impl UserStatePayload {
    async fn user_id(&self) -> &ID {
        &self.user_id
    }

    async fn version(&self) -> Uuid {
        self.version
    }

    #[graphql(directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)))]
    async fn user(&self, ctx: &Context<'_>) -> GraphqlResult<Option<&UserNode>> {
        payload_user(ctx, &self.user).await
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use async_graphql::MaybeUndefined;
    use identity_domain::user::UserTheme;

    use super::{UserProfilePatchInput, normalize_reason, optional_identifier};

    #[test]
    fn omitted_cleared_and_set_profile_values_keep_their_distinct_meaning() {
        let patch = UserProfilePatchInput {
            given_name: MaybeUndefined::Undefined,
            nickname: MaybeUndefined::Null,
            middle_name: MaybeUndefined::Value("  Ada  ".to_owned()),
            ..Default::default()
        }
        .into_patch()
        .unwrap();

        assert_eq!(patch.given_name, None);
        assert_eq!(patch.nickname, Some(None));
        assert_eq!(patch.middle_name, Some(Some("Ada".to_owned())));
    }

    #[test]
    fn theme_is_parsed_and_unknown_values_are_rejected() {
        let theme = |theme| {
            UserProfilePatchInput {
                theme,
                ..Default::default()
            }
            .into_patch()
            .map(|patch| patch.theme)
        };
        assert_eq!(
            theme(MaybeUndefined::Value(" dark ".to_owned())).unwrap(),
            Some(Some(UserTheme::Dark))
        );
        assert_eq!(theme(MaybeUndefined::Null).unwrap(), Some(None));
        assert_eq!(theme(MaybeUndefined::Undefined).unwrap(), None);
        assert!(theme(MaybeUndefined::Value("sepia".to_owned())).is_err());
    }

    #[test]
    fn reason_is_trimmed_and_bounded() {
        assert_eq!(
            normalize_reason("  disable for abuse  ").as_deref(),
            Some("disable for abuse")
        );
        assert_eq!(normalize_reason("   "), Some(String::new()));
        assert_eq!(
            normalize_reason(&"界".repeat(1000)),
            Some("界".repeat(1000))
        );
        assert_eq!(normalize_reason(&"界".repeat(1001)), None);
    }

    #[test]
    fn null_identifier_is_distinct_from_omitted_and_value() {
        assert_eq!(optional_identifier(MaybeUndefined::Undefined), Ok(None));
        assert!(optional_identifier(MaybeUndefined::Null).is_err());
        assert_eq!(
            optional_identifier(MaybeUndefined::Value("ada".to_owned())),
            Ok(Some("ada".to_owned()))
        );
    }
}

/// Sessions of one user to revoke.
#[derive(Clone, InputObject)]
pub(super) struct RevokeUserSessionsInput {
    pub id: ID,
    /// Sessions to revoke; every active session when omitted.
    #[graphql(validator(max_items = 100))]
    pub session_ids: Option<Vec<ID>>,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(super) struct ResetUserPasswordPayload {
    state: UserStatePayload,
    temporary_password: String,
}

impl ResetUserPasswordPayload {
    pub(super) fn new(
        user: User,
        temporary_password: String,
        client_mutation_id: Option<String>,
    ) -> Self {
        Self {
            state: UserStatePayload::new(user, client_mutation_id),
            temporary_password,
        }
    }
}

#[Object]
impl ResetUserPasswordPayload {
    async fn user_id(&self) -> &ID {
        &self.state.user_id
    }

    async fn version(&self) -> Uuid {
        self.state.version
    }

    #[graphql(directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)))]
    async fn user(&self, ctx: &Context<'_>) -> GraphqlResult<Option<&UserNode>> {
        payload_user(ctx, &self.state.user).await
    }

    /// The generated password, shown once: it is not stored and cannot be
    /// read again. The user must replace it at the next sign-in.
    async fn temporary_password(&self) -> &str {
        &self.temporary_password
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.state.client_mutation_id.as_deref()
    }
}

pub(super) struct DeleteUserPayload {
    deleted_user_id: ID,
    client_mutation_id: Option<String>,
}

impl DeleteUserPayload {
    pub(super) fn new(user: &User, client_mutation_id: Option<String>) -> Self {
        Self {
            deleted_user_id: user_global_id(user.oid),
            client_mutation_id,
        }
    }
}

#[Object]
impl DeleteUserPayload {
    async fn deleted_user_id(&self) -> &ID {
        &self.deleted_user_id
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.client_mutation_id.as_deref()
    }
}

#[derive(Clone, InputObject)]
pub(super) struct SendUserInvitationInput {
    pub id: ID,
    #[graphql(default, validator(chars_max_length = 1000))]
    pub reason: String,
    #[graphql(validator(chars_max_length = 255))]
    pub client_mutation_id: Option<String>,
}

pub(super) struct SendUserInvitationPayload {
    state: UserStatePayload,
    invitation: account::UserInvitation,
}

impl SendUserInvitationPayload {
    pub(super) fn new(
        user: User,
        invitation: identity_application::user::invitation::UserInvitationStatus,
        client_mutation_id: Option<String>,
    ) -> Self {
        Self {
            state: UserStatePayload::new(user, client_mutation_id),
            invitation: invitation.into(),
        }
    }
}

#[Object]
impl SendUserInvitationPayload {
    async fn user_id(&self) -> &ID {
        &self.state.user_id
    }

    #[graphql(directive = access::apply(ManagementGuard::policy(ManagementScope::UsersRead)))]
    async fn user(&self, ctx: &Context<'_>) -> GraphqlResult<Option<&UserNode>> {
        payload_user(ctx, &self.state.user).await
    }

    /// The invitation just sent.
    async fn invitation(&self) -> &account::UserInvitation {
        &self.invitation
    }

    async fn client_mutation_id(&self) -> Option<&str> {
        self.state.client_mutation_id.as_deref()
    }
}
