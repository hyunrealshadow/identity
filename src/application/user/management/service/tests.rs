use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use identity_domain::{
    authorization::{ActorContext, ActorPrincipal, HumanAuthenticationContext, RequestId},
    user::{RequiredAction, RequiredActions, User, UserOid},
};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use crate::authorization::ManagementAuthority;

fn change_password() -> RequiredActions {
    [RequiredAction::ChangePassword].into()
}

use super::{
    super::model, UserManagementService, normalize_filter, validate_reason, validate_username_field,
};
use crate::{
    authentication::{
        password::{HashOptions, PasswordHashError, PasswordHasher, VerifyResult},
        password_policy::BreachedPasswordChecker,
        settings::PasswordSettings,
    },
    data_protection::DataProtector,
    domain::key::DataProtectionError,
    email::settings::EmailPolicySettings,
    error::{AppError, kind::ErrorKind},
    setting::Setting,
    user::{
        Password,
        management::{
            CreateUserTransaction, UpdateUserTransaction, UserFilter,
            UserManagementMutationOutcome, UserManagementPageData, UserManagementQuery,
            UserPageRequest, UserRepository, UserRepositoryError, UserStateCommand,
            UserStateTransaction,
        },
    },
};

struct StubRepository {
    outcome: Option<UserManagementMutationOutcome>,
}

#[async_trait]
impl UserRepository for StubRepository {
    async fn find_by_identifier(&self, _identifier: &str) -> Result<User, UserRepositoryError> {
        Err(UserRepositoryError::UserNotFound)
    }

    async fn find_by_oid(&self, _oid: UserOid) -> Result<Option<User>, UserRepositoryError> {
        Ok(None)
    }

    async fn increment_failed_attempts(
        &self,
        _user_oid: UserOid,
        _lock_threshold: i32,
        _lock_until: Timestamp,
    ) -> Result<i32, UserRepositoryError> {
        Ok(0)
    }

    async fn reset_failed_attempts(&self, _user_oid: UserOid) -> Result<(), UserRepositoryError> {
        Ok(())
    }

    async fn update_identifier(
        &self,
        _oid: UserOid,
        _update: identity_domain::user::UserIdentifierUpdate,
    ) -> Result<Option<User>, UserRepositoryError> {
        Ok(None)
    }

    async fn update_profile(
        &self,
        _oid: UserOid,
        _patch: identity_domain::user::UserProfilePatch,
    ) -> Result<Option<User>, UserRepositoryError> {
        Ok(None)
    }

    async fn count_users(&self, _filter: UserFilter) -> Result<u64, UserRepositoryError> {
        Ok(0)
    }

    async fn list_users(
        &self,
        _query: UserManagementQuery,
    ) -> Result<UserManagementPageData, UserRepositoryError> {
        Ok(UserManagementPageData {
            items: Vec::new(),
            has_previous_page: false,
            has_next_page: false,
        })
    }

    async fn find_users(&self, _user_oids: Vec<UserOid>) -> Result<Vec<User>, UserRepositoryError> {
        Ok(Vec::new())
    }

    async fn create_user(
        &self,
        _command: CreateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn update_user(
        &self,
        _command: UpdateUserTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn set_user_enabled(
        &self,
        _command: UserStateTransaction,
        _enabled: bool,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn unlock_user(
        &self,
        _command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn reset_user_password(
        &self,
        _command: UserStateTransaction,
        _password: crate::user::Password,
        _keep_history: u32,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn reset_user_mfa(
        &self,
        _command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn revoke_user_sessions(
        &self,
        _command: crate::user::management::RevokeUserSessionsTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn delete_user(
        &self,
        _command: UserStateTransaction,
    ) -> Result<UserManagementMutationOutcome, UserRepositoryError> {
        Ok(self
            .outcome
            .clone()
            .unwrap_or(UserManagementMutationOutcome::UserNotFound))
    }

    async fn send_user_invitation(
        &self,
        _command: crate::user::management::SendUserInvitationTransaction,
    ) -> Result<crate::user::management::UserInvitationOutcome, UserRepositoryError> {
        Ok(crate::user::management::UserInvitationOutcome::UserNotFound)
    }
}

struct TestProtector;

#[async_trait]
impl DataProtector for TestProtector {
    async fn protect(
        &self,
        _purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, DataProtectionError> {
        Ok(String::from_utf8_lossy(plaintext).into_owned())
    }

    async fn unprotect(&self, _purpose: &str, token: &str) -> Result<Vec<u8>, DataProtectionError> {
        Ok(token.as_bytes().to_vec())
    }
}

struct NeverHasher;

impl PasswordHasher for NeverHasher {
    fn hash(&self, _: &str, _: &HashOptions) -> Result<Password, PasswordHashError> {
        Err(PasswordHashError::HashFailed("not used".to_owned()))
    }
    fn verify(
        &self,
        _: &str,
        _: &Password,
        _: &HashOptions,
    ) -> Result<VerifyResult, PasswordHashError> {
        Err(PasswordHashError::HashFailed("not used".to_owned()))
    }
}

struct NeverBreached;

#[async_trait]
impl BreachedPasswordChecker for NeverBreached {
    async fn is_breached(&self, _: &str) -> Result<bool, AppError> {
        Ok(false)
    }
}

fn service(outcome: UserManagementMutationOutcome) -> UserManagementService {
    UserManagementService::new(
        Arc::new(StubRepository {
            outcome: Some(outcome),
        }),
        Arc::new(NeverHasher),
        Arc::new(NeverBreached),
        Setting::<PasswordSettings>::default(),
        Setting::<EmailPolicySettings>::default(),
        Arc::new(TestProtector),
    )
}

fn authority() -> ManagementAuthority {
    ManagementAuthority::new(
        ActorContext::for_user(
            UserOid::generate(),
            HumanAuthenticationContext::aal2(None),
            RequestId::new("request-1").unwrap(),
            None,
        ),
        BTreeSet::new(),
        identity_domain::client::ClientOid::generate(),
    )
}

fn create_command(password: Option<&str>, send_invitation: bool) -> model::CreateUserCommand {
    model::CreateUserCommand {
        username: "new-user".to_owned(),
        email: "new-user@example.test".to_owned(),
        password: password.map(model::UserPassword::new),
        send_invitation,
        profile: Default::default(),
        reason: String::new(),
        client_mutation_id: None,
    }
}

#[tokio::test]
async fn a_new_user_needs_exactly_one_first_sign_in_method() {
    let service = service(UserManagementMutationOutcome::UserNotFound);
    for command in [
        create_command(None, false),
        create_command(Some("correct horse battery staple"), true),
    ] {
        let error = service
            .create_user(&authority(), command)
            .await
            .unwrap_err();
        assert_eq!(error.code(), 16000);
        assert_eq!(error.children_code(), Some(16029));
    }
}

#[tokio::test]
async fn invitations_need_email_delivery() {
    let service = service(UserManagementMutationOutcome::UserNotFound);
    assert!(!service.invitations_available());
    let error = service
        .create_user(&authority(), create_command(None, true))
        .await
        .unwrap_err();
    assert_eq!(error.code(), 16025);
    let error = service
        .send_user_invitation(
            &authority(),
            model::SendUserInvitationCommand {
                user_oid: UserOid::generate(),
                reason: String::new(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), 16025);
}

#[test]
fn reason_is_trimmed_and_bounded() {
    assert_eq!(validate_reason("  reviewed  ").unwrap(), "reviewed");
    assert_eq!(validate_reason("   ").unwrap(), "");
    assert_eq!(
        validate_reason(&"x".repeat(1_001))
            .unwrap_err()
            .children_code(),
        Some(16011)
    );
}

#[test]
fn username_validation_preserves_input_and_normalizes_for_uniqueness() {
    assert_eq!(
        validate_username_field(" Alice-01 ").unwrap(),
        ("Alice-01".to_owned(), "alice-01".to_owned())
    );
    assert_eq!(validate_username_field("a").unwrap_err().code(), 16000);
}

#[test]
fn filter_normalization_lowercases_and_rejects_reversed_dates() {
    let filter = UserFilter {
        query: Some("  ADA  ".to_owned()),
        username: Some(" ALICE ".to_owned()),
        ..Default::default()
    };
    let normalized = normalize_filter(filter).unwrap();
    assert_eq!(normalized.query.as_deref(), Some("ada"));
    assert_eq!(normalized.username.as_deref(), Some("alice"));

    let reversed = UserFilter {
        created_from: Some(Timestamp::now()),
        created_before: Some(Timestamp::now() - SignedDuration::from_secs(1)),
        ..Default::default()
    };
    assert_eq!(normalize_filter(reversed).unwrap_err().code(), 16015);
}

#[tokio::test]
async fn a_stale_version_becomes_a_localized_conflict() {
    let service = service(UserManagementMutationOutcome::VersionConflict {
        current_version: Uuid::new_v4(),
    });
    let error = service
        .unlock_user(
            &authority(),
            UserStateCommand {
                user_oid: UserOid::generate(),
                expected_version: Uuid::new_v4(),
                reason: "unlock".to_owned(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), 16008);
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert!(error.params().get("current_version").is_some());
}

#[test]
fn temporary_passwords_are_long_unambiguous_and_distinct() {
    let first = super::temporary_password();
    let second = super::temporary_password();
    assert_ne!(first, second);
    for password in [&first, &second] {
        assert_eq!(password.len(), super::TEMPORARY_PASSWORD_LENGTH);
        assert!(!password.contains('-'));
        assert!(!password.contains(['0', 'O', '1', 'l', 'I']));
        assert!(
            password
                .bytes()
                .all(|b| super::TEMPORARY_PASSWORD_ALL.contains(&b))
        );
        assert!(
            password
                .bytes()
                .any(|b| super::TEMPORARY_PASSWORD_LOWER.contains(&b))
        );
        assert!(
            password
                .bytes()
                .any(|b| super::TEMPORARY_PASSWORD_UPPER.contains(&b))
        );
        assert!(
            password
                .bytes()
                .any(|b| super::TEMPORARY_PASSWORD_DIGITS.contains(&b))
        );
        assert!(
            password
                .bytes()
                .any(|b| super::TEMPORARY_PASSWORD_SYMBOLS.contains(&b))
        );
        crate::authentication::password_policy::validate_password(password, &[], "password")
            .unwrap();
    }
}

#[tokio::test]
async fn refused_admin_operations_become_their_own_errors() {
    let command = || model::UserStateCommand {
        user_oid: UserOid::generate(),
        expected_version: Uuid::new_v4(),
        reason: String::new(),
        client_mutation_id: None,
    };
    let error = service(UserManagementMutationOutcome::NotDisabled)
        .delete_user(&authority(), command())
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        crate::error::codes::user_management::UserManagementErrorCode::UserNotDisabled as u32
    );
    let error = service(UserManagementMutationOutcome::NoPassword)
        .reset_user_mfa(&authority(), command())
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        crate::error::codes::user_management::UserManagementErrorCode::UserHasNoPassword as u32
    );
    let error = service(UserManagementMutationOutcome::SessionNotFound)
        .revoke_user_sessions(
            &authority(),
            model::RevokeUserSessionsCommand {
                user_oid: UserOid::generate(),
                sessions: Some(vec![Uuid::new_v4()]),
                reason: String::new(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        crate::error::codes::user_management::UserManagementErrorCode::SessionNotFound as u32
    );
}

#[tokio::test]
async fn self_credential_actions_are_refused_for_users_only() {
    let auth = authority();
    let ActorPrincipal::User {
        user_oid: self_oid, ..
    } = auth.actor.principal
    else {
        panic!("expected user actor");
    };
    let service = service(UserManagementMutationOutcome::UserNotFound);
    let state = model::UserStateCommand {
        user_oid: self_oid,
        expected_version: Uuid::new_v4(),
        reason: String::new(),
        client_mutation_id: None,
    };
    let self_code =
        crate::error::codes::user_management::UserManagementErrorCode::SelfCredentialActionNotAllowed as u32;
    let not_found_code =
        crate::error::codes::user_management::UserManagementErrorCode::UserNotFound as u32;

    let err = service
        .reset_user_password(&auth, state.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(err.code(), self_code);

    let err = service.reset_user_mfa(&auth, state).await.unwrap_err();
    assert_eq!(err.code(), self_code);

    let update = |required_actions| model::UpdateUserCommand {
        user_oid: self_oid,
        username: None,
        email: None,
        email_verified: None,
        required_actions,
        profile: Default::default(),
        expected_version: Uuid::new_v4(),
        reason: String::new(),
        client_mutation_id: None,
    };
    let err = service
        .update_user(&auth, update(Some(change_password())))
        .await
        .unwrap_err();
    assert_eq!(err.code(), self_code);

    for keep_or_clear in [None, Some(RequiredActions::new())] {
        let err = service
            .update_user(&auth, update(keep_or_clear))
            .await
            .unwrap_err();
        assert_eq!(err.code(), not_found_code);
    }

    let machine_auth = ManagementAuthority::new(
        ActorContext::for_client(
            identity_domain::client::ClientOid::generate(),
            RequestId::new("request-client").unwrap(),
            None,
        ),
        BTreeSet::new(),
        identity_domain::client::ClientOid::generate(),
    );
    let err = service
        .reset_user_mfa(
            &machine_auth,
            model::UserStateCommand {
                user_oid: self_oid,
                expected_version: Uuid::new_v4(),
                reason: String::new(),
                client_mutation_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), not_found_code);
    let err = service
        .update_user(&machine_auth, update(Some(change_password())))
        .await
        .unwrap_err();
    assert_eq!(err.code(), not_found_code);
}

#[tokio::test]
async fn conflicting_pagination_is_rejected_before_storage() {
    let service = service(UserManagementMutationOutcome::UserNotFound);
    let error = service
        .list_users(UserPageRequest {
            page: crate::pagination::PageInput {
                first: Some(10),
                last: Some(5),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), 16013);
}

trait ChildCode {
    fn children_code(&self) -> Option<u32>;
}

impl ChildCode for AppError {
    fn children_code(&self) -> Option<u32> {
        self.validation()
            .and_then(|details| details.fields().first())
            .map(|field| field.code())
    }
}

#[tokio::test]
async fn an_administrator_password_reset_emails_the_user_and_a_refused_one_does_not() {
    use crate::{
        authentication::mfa::test_hasher::SaltedHasher,
        user::security_notification::test_support::{notifier, user},
    };

    let account = user(true);
    let (notices, outbox) = notifier(account.clone(), true);
    let service = UserManagementService::new(
        Arc::new(StubRepository {
            outcome: Some(UserManagementMutationOutcome::Success(Box::new(
                account.clone(),
            ))),
        }),
        Arc::new(SaltedHasher),
        Arc::new(NeverBreached),
        Setting::<PasswordSettings>::default(),
        Setting::<EmailPolicySettings>::default(),
        Arc::new(TestProtector),
    )
    .with_notifier(Arc::new(notices));
    let auth = authority();
    let command = |user_oid| model::UserStateCommand {
        user_oid,
        expected_version: Uuid::new_v4(),
        reason: String::new(),
        client_mutation_id: None,
    };

    service
        .reset_user_password(&auth, command(account.oid))
        .await
        .unwrap();
    {
        let queued = outbox.0.lock().unwrap();
        assert_eq!(queued.len(), 1);
        assert!(queued[0].message.html.contains("password_changed"));
    }

    let ActorPrincipal::User {
        user_oid: self_oid, ..
    } = auth.actor.principal
    else {
        panic!("expected user actor");
    };
    assert!(
        service
            .reset_user_password(&auth, command(self_oid))
            .await
            .is_err()
    );
    assert_eq!(
        outbox.0.lock().unwrap().len(),
        1,
        "a refused reset sends nothing"
    );
}
