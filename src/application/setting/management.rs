//! Instance settings management: reading and editing the instance-wide
//! settings an operator may change at runtime.
//!
//! Editable settings are arranged in groups, distinct from the storage sections
//! they are bound from. Each group is written as a whole with its own
//! optimistic-lock `version`: a UUID derived from its stored values, so any
//! successful change replaces it and a stale editor is rejected. Public addresses and installation facts are read-only here; they
//! are deployment configuration, not runtime preferences.
//!
//! The entry guard established the management scope when the request started.
//! The repository re-checks live authority, compares the version and appends
//! the semantic audit record inside the write transaction.

use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::{
    audit::{AuditAction, AuditChanges, AuditField, AuditRecord},
    authorization::{ManagementScope, builtin::deterministic_oid},
};
use jiff::Timestamp;
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

pub use super::definitions::{
    ACCESS_TOKEN_LIFETIME_RANGE, ARGON2_MEMORY_COST_RANGE, ARGON2_PARALLELISM_RANGE,
    ARGON2_TIME_COST_RANGE, AUTHORIZATION_CODE_LIFETIME_RANGE, DEVICE_AUTHORIZATION_LIFETIME_RANGE,
    DEVICE_POLLING_INTERVAL_RANGE, ELEVATED_AUTHENTICATION_LIFETIME_MINUTES_RANGE,
    ID_TOKEN_LIFETIME_RANGE, LOCKOUT_DURATION_MINUTES_RANGE, LOGIN_LIFETIME_MINUTES_RANGE,
    MAX_FAILED_ATTEMPTS_RANGE, PASSWORD_HISTORY_COUNT_RANGE, PASSWORD_MAX_AGE_DAYS_RANGE,
    PASSWORD_MIN_LENGTH_RANGE, PUSHED_AUTHORIZATION_LIFETIME_RANGE,
    RECENT_AUTHENTICATION_LIFETIME_MINUTES_RANGE, REFRESH_TOKEN_LIFETIME_DAYS_RANGE,
    SESSION_LIFETIME_HOURS_RANGE,
};
use super::{
    AppSettings, EmailDeliverySettings, EmailPolicySettings, EmailTemplatesSettings,
    InstallationSettings, OpenIdConnectSettings, PasswordSettings, SMTP_AUTHENTICATION_KEY,
    SessionSettings, SettingChanges, SettingSection, SettingsSnapshot, SignInSettings,
    email::{
        EmailManagementDependencies, email_delivery_audit_values, email_delivery_secrets_changed,
        email_template_audit_values,
    },
    runtime::RefreshableSetting,
};
pub use crate::{authorization::MAX_CLIENT_MUTATION_ID_LENGTH, setting::SettingRange};
use crate::{
    authorization::{ManagementAuthority, ManagementAuthorizationError},
    email::{EmailTemplateKind, EmailTemplates},
    error::{
        AppError,
        codes::{authorization, instance},
    },
    observability::{BusinessEvent, EventSink, EventValue, NoopEventSink, error_outcome},
};

/// One editable group of instance settings, written and versioned as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditableSettingGroup {
    Protocol,
    Authentication,
    Session,
    /// How email is delivered.
    Email,
    /// Lifetimes, resend cadence, and send limits of system emails.
    EmailPolicy,
    /// Every locale of one email template.
    EmailTemplate(EmailTemplateKind),
}

impl EditableSettingGroup {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Authentication => "authentication",
            Self::Session => "session",
            Self::Email => "email",
            Self::EmailPolicy => "email_policy",
            Self::EmailTemplate(EmailTemplateKind::SignInCode) => "email_template.sign_in_code",
            Self::EmailTemplate(EmailTemplateKind::EmailVerification) => {
                "email_template.email_verification"
            }
            Self::EmailTemplate(EmailTemplateKind::PasswordReset) => {
                "email_template.password_reset"
            }
            Self::EmailTemplate(EmailTemplateKind::UserInvitation) => {
                "email_template.user_invitation"
            }
            Self::EmailTemplate(EmailTemplateKind::Registration) => "email_template.registration",
            Self::EmailTemplate(EmailTemplateKind::SecurityNotification) => {
                "email_template.security_notification"
            }
        }
    }

    #[must_use]
    pub const fn audit_action(self) -> AuditAction {
        match self {
            Self::Protocol => AuditAction::SettingProtocolUpdate,
            Self::Authentication => AuditAction::SettingAuthenticationUpdate,
            Self::Session => AuditAction::SettingSessionUpdate,
            Self::Email => AuditAction::SettingEmailUpdate,
            Self::EmailPolicy => AuditAction::SettingEmailPolicyUpdate,
            Self::EmailTemplate(_) => AuditAction::SettingEmailTemplateUpdate,
        }
    }

    /// The scope that allows changing this group.
    #[must_use]
    pub const fn write_scope(self) -> ManagementScope {
        match self {
            Self::Protocol => ManagementScope::ProtocolSettingsWrite,
            Self::Authentication => ManagementScope::AuthenticationSettingsWrite,
            Self::Session => ManagementScope::SessionSettingsWrite,
            Self::Email | Self::EmailPolicy => ManagementScope::EmailSettingsWrite,
            Self::EmailTemplate(_) => ManagementScope::EmailTemplatesWrite,
        }
    }

    /// Stable audit target identity of this group.
    #[must_use]
    pub fn audit_target_oid(self) -> Uuid {
        deterministic_oid(&format!("instance-setting-section:{}", self.as_str()))
    }

    /// The optimistic-lock version of this group in `state`.
    #[must_use]
    pub fn version(self, state: &InstanceSettingsState) -> Uuid {
        match self {
            Self::Protocol => content_version(self, &state.openid_connect),
            Self::Authentication => content_version(self, &state.authentication),
            Self::Session => content_version(self, &state.session),
            Self::Email => content_version(self, &state.email_delivery),
            Self::EmailPolicy => content_version(self, &state.email_policy),
            Self::EmailTemplate(kind) => content_version(self, &state.email_templates.get(&kind)),
        }
    }

    /// Builds the semantic audit record comparing `before` and `after` for this
    /// group, redacting delivery secrets and hashing email template bodies.
    #[must_use]
    pub fn audit_record(
        self,
        before: &InstanceSettingsState,
        after: &InstanceSettingsState,
    ) -> AuditRecord {
        let mut audited = AuditChanges::new();
        match self {
            Self::Protocol => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_serialize(&before.openid_connect),
                    &crate::audit::audit_value_from_serialize(&after.openid_connect),
                );
            }
            Self::Authentication => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_serialize(&before.authentication),
                    &crate::audit::audit_value_from_serialize(&after.authentication),
                );
            }
            Self::Session => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_serialize(&before.session),
                    &crate::audit::audit_value_from_serialize(&after.session),
                );
            }
            Self::Email => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_json(email_delivery_audit_values(
                        &before.email_delivery,
                    )),
                    &crate::audit::audit_value_from_json(email_delivery_audit_values(
                        &after.email_delivery,
                    )),
                );
                if email_delivery_secrets_changed(&before.email_delivery, &after.email_delivery) {
                    audited.secret(AuditField::Password);
                }
            }
            Self::EmailPolicy => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_serialize(&before.email_policy),
                    &crate::audit::audit_value_from_serialize(&after.email_policy),
                );
            }
            Self::EmailTemplate(kind) => {
                audited.diff(
                    AuditField::Settings,
                    &crate::audit::audit_value_from_json(email_template_audit_values(
                        before.email_templates.get(&kind),
                    )),
                    &crate::audit::audit_value_from_json(email_template_audit_values(
                        after.email_templates.get(&kind),
                    )),
                );
            }
        }
        AuditRecord::success(self.audit_action(), self.audit_target_oid()).changes(audited)
    }
}

/// A UUID determined by the group's stored values: identical values give the
/// same version, and any change gives another one.
fn content_version<T: Serialize>(group: EditableSettingGroup, value: &T) -> Uuid {
    let encoded = serde_json::to_string(&(group.as_str(), value)).unwrap_or_default();
    deterministic_oid(&format!("instance-setting-version:{encoded}"))
}

/// The password and sign-in settings edited as one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthenticationSettings {
    pub password: PasswordSettings,
    pub sign_in: SignInSettings,
}

/// Every instance setting this surface reads, as stored right now.
#[derive(Debug, Clone, PartialEq)]
pub struct InstanceSettingsState {
    pub app: AppSettings,
    pub installation: InstallationSettings,
    pub openid_connect: OpenIdConnectSettings,
    pub session: SessionSettings,
    pub authentication: AuthenticationSettings,
    pub email_delivery: EmailDeliverySettings,
    /// The `oid` of the stored row owning the delivery secrets, if any.
    pub email_delivery_owner: Option<Uuid>,
    pub email_policy: EmailPolicySettings,
    pub email_templates: EmailTemplates,
}

impl From<&SettingsSnapshot> for InstanceSettingsState {
    fn from(snapshot: &SettingsSnapshot) -> Self {
        Self {
            app: snapshot.section::<AppSettings>(),
            installation: snapshot.section::<InstallationSettings>(),
            openid_connect: snapshot.section::<OpenIdConnectSettings>(),
            session: snapshot.section::<SessionSettings>(),
            authentication: AuthenticationSettings {
                password: snapshot.section::<PasswordSettings>(),
                sign_in: snapshot.section::<SignInSettings>(),
            },
            email_delivery: snapshot.section::<EmailDeliverySettings>(),
            email_delivery_owner: snapshot.row_oid(SMTP_AUTHENTICATION_KEY),
            email_policy: snapshot.section::<EmailPolicySettings>(),
            email_templates: snapshot.section::<EmailTemplatesSettings>().0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralSettingsView {
    pub issuer: Option<String>,
    pub login_url: Option<String>,
    pub console_url: Option<String>,
    pub initialized_at: Option<Timestamp>,
}

/// One editable group as stored, with its optimistic-lock version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditableSettingsView<T> {
    pub settings: T,
    pub version: Uuid,
}

/// Replaces one editable group with `settings`.
#[derive(Debug, Clone)]
pub struct UpdateSettingsCommand<T> {
    pub settings: T,
    pub expected_version: Uuid,
    pub client_mutation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSettingsView {
    pub general: GeneralSettingsView,
    pub protocol: EditableSettingsView<OpenIdConnectSettings>,
    pub authentication: EditableSettingsView<AuthenticationSettings>,
    pub session: EditableSettingsView<SessionSettings>,
    /// Email can be sent, which sign-in options that send it need.
    pub email_delivery_configured: bool,
}

impl From<&InstanceSettingsState> for InstanceSettingsView {
    fn from(state: &InstanceSettingsState) -> Self {
        Self {
            general: GeneralSettingsView {
                issuer: state.app.domain.clone(),
                login_url: state.app.login_domain.clone(),
                console_url: state.app.console_domain.clone(),
                initialized_at: state.installation.initialized_at,
            },
            protocol: EditableSettingsView {
                settings: state.openid_connect.clone(),
                version: EditableSettingGroup::Protocol.version(state),
            },
            authentication: EditableSettingsView {
                settings: state.authentication.clone(),
                version: EditableSettingGroup::Authentication.version(state),
            },
            session: EditableSettingsView {
                settings: state.session,
                version: EditableSettingGroup::Session.version(state),
            },
            email_delivery_configured: state.email_delivery.is_configured(),
        }
    }
}

/// Derives the replacement settings from the state read in the write transaction.
pub type SettingChangesBuilder =
    Box<dyn FnOnce(&InstanceSettingsState) -> Result<SettingChanges, AppError> + Send>;

/// Validated settings changes together with the semantic audit record prepared
/// inside the write transaction.
pub struct PreparedInstanceSettingUpdate {
    pub changes: SettingChanges,
    pub audit_record: AuditRecord,
}

pub type InstanceSettingUpdatePreparer = Box<
    dyn FnOnce(
            &SettingsSnapshot,
        ) -> Result<PreparedInstanceSettingUpdate, InstanceSettingRepositoryError>
        + Send,
>;

/// A transactional instance settings write.
///
/// The repository reads the current snapshot inside the transaction lock and
/// invokes `prepare` to check optimistic-lock `version`, derive `changes`, and
/// build the semantic `audit_record`.
pub struct UpdateInstanceSettingsTransaction {
    pub authority: ManagementAuthority,
    pub group: EditableSettingGroup,
    pub prepare: InstanceSettingUpdatePreparer,
}

impl UpdateInstanceSettingsTransaction {
    #[must_use]
    pub fn for_group(
        authority: ManagementAuthority,
        group: EditableSettingGroup,
        expected_version: Uuid,
        build: SettingChangesBuilder,
    ) -> Self {
        Self {
            authority,
            group,
            prepare: Box::new(move |snapshot| {
                let current = InstanceSettingsState::from(snapshot);
                let current_version = group.version(&current);
                if current_version != expected_version {
                    return Err(InstanceSettingRepositoryError::VersionConflict {
                        current_version,
                    });
                }
                let changes = build(&current).map_err(InstanceSettingRepositoryError::Invalid)?;
                let next = InstanceSettingsState::from(&snapshot.with_changes(&changes));
                let audit_record = group.audit_record(&current, &next);
                Ok(PreparedInstanceSettingUpdate {
                    changes,
                    audit_record,
                })
            }),
        }
    }
}

#[derive(Debug, Error)]
pub enum InstanceSettingRepositoryError {
    #[error("instance settings storage failed")]
    Storage(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("management authorization failed")]
    Authorization(#[source] ManagementAuthorizationError),
    #[error("security audit write failed")]
    AuditFailed(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("no recoverable authorization administrator would remain")]
    LastRecoverableAdministrator,
    #[error("settings group version conflict")]
    VersionConflict { current_version: Uuid },
    #[error("invalid settings change")]
    Invalid(#[source] AppError),
}

#[async_trait]
pub trait InstanceSettingRepository: Send + Sync {
    /// Reads the stored settings directly, not through the runtime snapshot,
    /// so an editor sees the version a write will compare against.
    async fn load_snapshot(&self) -> Result<SettingsSnapshot, InstanceSettingRepositoryError>;

    async fn update(
        &self,
        transaction: UpdateInstanceSettingsTransaction,
    ) -> Result<SettingsSnapshot, InstanceSettingRepositoryError>;
}

pub struct InstanceSettingService {
    pub(super) repository: Arc<dyn InstanceSettingRepository>,
    runtime: Arc<dyn RefreshableSetting>,
    pub(super) events: Arc<dyn EventSink>,
    pub(super) email: Option<EmailManagementDependencies>,
}

impl InstanceSettingService {
    #[must_use]
    pub fn new(
        repository: Arc<dyn InstanceSettingRepository>,
        runtime: Arc<dyn RefreshableSetting>,
    ) -> Self {
        Self {
            repository,
            runtime,
            events: Arc::new(NoopEventSink),
            email: None,
        }
    }

    /// Allow editing email delivery and templates and sending test email.
    #[must_use]
    pub fn with_email(mut self, dependencies: EmailManagementDependencies) -> Self {
        self.email = Some(dependencies);
        self
    }

    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    #[tracing::instrument(skip_all, name = "setting.instance.read")]
    pub async fn read(&self) -> Result<InstanceSettingsView, AppError> {
        Ok(InstanceSettingsView::from(&self.load().await?))
    }

    pub(super) async fn load(&self) -> Result<InstanceSettingsState, AppError> {
        let snapshot = self
            .repository
            .load_snapshot()
            .await
            .map_err(map_repository_error)?;
        Ok(InstanceSettingsState::from(&snapshot))
    }

    #[tracing::instrument(skip_all, name = "setting.protocol.update")]
    pub async fn update_protocol(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<OpenIdConnectSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let next = command.settings;
            next.validate()?;
            let build = move |current: &InstanceSettingsState| {
                let mut merged = next.clone();
                merged.default_signing_algorithm = current.openid_connect.default_signing_algorithm;
                Ok(SettingChanges::default().set_section(&merged)?)
            };
            self.write(
                authority,
                EditableSettingGroup::Protocol,
                command.expected_version,
                Box::new(build),
            )
            .await
            .map(|state| InstanceSettingsView::from(&state))
        }
        .await;
        self.emit(EditableSettingGroup::Protocol, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "setting.authentication.update")]
    pub async fn update_authentication(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<AuthenticationSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let AuthenticationSettings {
                password: next_password,
                sign_in: next_sign_in,
            } = command.settings;
            next_password.validate()?;
            next_sign_in.validate()?;
            let build = move |state: &InstanceSettingsState| {
                // Turning email sign-in on needs a way to send it. Once on,
                // it stays saved if delivery is later turned off; it is then
                // simply not offered.
                if next_sign_in.email_sign_in_enabled
                    && !state.authentication.sign_in.email_sign_in_enabled
                    && !state.email_delivery.is_configured()
                {
                    return Err(instance::error::EmailDeliveryNotConfigured
                        .with_field("email_sign_in_enabled"));
                }
                if next_sign_in.password_reset_enabled
                    && !state.authentication.sign_in.password_reset_enabled
                    && !state.email_delivery.is_configured()
                {
                    return Err(instance::error::EmailDeliveryNotConfigured
                        .with_field("password_reset_enabled"));
                }
                if next_sign_in.registration_enabled
                    && !state.authentication.sign_in.registration_enabled
                    && !state.email_delivery.is_configured()
                {
                    return Err(instance::error::EmailDeliveryNotConfigured
                        .with_field("registration_enabled"));
                }
                Ok(SettingChanges::default()
                    .set_section(&next_password)?
                    .set_section(&next_sign_in)?)
            };
            self.write(
                authority,
                EditableSettingGroup::Authentication,
                command.expected_version,
                Box::new(build),
            )
            .await
            .map(|state| InstanceSettingsView::from(&state))
        }
        .await;
        self.emit(EditableSettingGroup::Authentication, &result);
        result
    }

    #[tracing::instrument(skip_all, name = "setting.session.update")]
    pub async fn update_session(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<SessionSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let result = async {
            validate_client_mutation_id(command.client_mutation_id.as_deref())?;
            let next = command.settings;
            next.validate()?;
            let build =
                move |_: &InstanceSettingsState| Ok(SettingChanges::default().set_section(&next)?);
            self.write(
                authority,
                EditableSettingGroup::Session,
                command.expected_version,
                Box::new(build),
            )
            .await
            .map(|state| InstanceSettingsView::from(&state))
        }
        .await;
        self.emit(EditableSettingGroup::Session, &result);
        result
    }

    pub(super) async fn write(
        &self,
        authority: &ManagementAuthority,
        group: EditableSettingGroup,
        expected_version: Uuid,
        build: SettingChangesBuilder,
    ) -> Result<InstanceSettingsState, AppError> {
        let snapshot = self
            .repository
            .update(UpdateInstanceSettingsTransaction::for_group(
                authority.clone(),
                group,
                expected_version,
                build,
            ))
            .await
            .map_err(map_repository_error)?;
        // Apply the change on this instance now; others pick it up on their
        // next refresh. The write itself has already committed.
        if let Err(error) = self.runtime.refresh_value().await {
            tracing::warn!(error = %error, "failed to refresh settings after update");
        }
        Ok(InstanceSettingsState::from(&snapshot))
    }

    pub(super) fn emit<T>(&self, group: EditableSettingGroup, result: &Result<T, AppError>) {
        let mut event = BusinessEvent::business(group.audit_action().into())
            .attribute("group", EventValue::Text(group.as_str().to_owned()));
        match result {
            Ok(_) => event = event.outcome("success"),
            Err(error) => {
                let (outcome, reason) = error_outcome(error);
                event = event
                    .outcome(outcome)
                    .reason(reason)
                    .attribute("error_code", EventValue::Integer(i64::from(error.code())));
            }
        }
        self.events.emit(event);
    }
}

pub(super) fn validate_client_mutation_id(value: Option<&str>) -> Result<(), AppError> {
    crate::authorization::validate_client_mutation_id_with(value, |max| {
        instance::error::InvalidClientMutationId::new(max).with_field("client_mutation_id")
    })
}

pub(super) fn map_repository_error(error: InstanceSettingRepositoryError) -> AppError {
    use InstanceSettingRepositoryError as Error;
    match error {
        error @ Error::Storage(_) => instance::error::StorageFailed.with_source(error),
        Error::Authorization(source) => AppError::from(source),
        error @ Error::AuditFailed(_) => authorization::error::AuditWriteFailed.with_source(error),
        Error::LastRecoverableAdministrator => authorization::error::LastOwnerProtected.into(),
        Error::VersionConflict { current_version } => instance::error::VersionConflict::new()
            .current_version(current_version)
            .with_field("expected_version"),
        Error::Invalid(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use identity_domain::client::OAuthProtocolVersion;

    use super::*;
    use crate::setting::{
        DeviceAuthorizationSettings, PushedAuthorizationSettings, TokenLifetimeSettings,
    };

    fn state() -> InstanceSettingsState {
        InstanceSettingsState {
            app: AppSettings::default(),
            installation: InstallationSettings::default(),
            openid_connect: OpenIdConnectSettings::default(),
            session: SessionSettings::default(),
            authentication: AuthenticationSettings {
                password: PasswordSettings::default(),
                sign_in: SignInSettings::default(),
            },
            email_delivery: EmailDeliverySettings::default(),
            email_delivery_owner: None,
            email_policy: EmailPolicySettings::default(),
            email_templates: EmailTemplates::new(),
        }
    }

    #[test]
    fn a_section_version_changes_only_with_its_own_values() {
        let before = state();
        let mut protocol_changed = before.clone();
        protocol_changed.openid_connect.dynamic_registration.enabled = true;
        let mut authentication_changed = before.clone();
        authentication_changed
            .authentication
            .password
            .breached_check_enabled = false;
        let mut enumeration_changed = before.clone();
        enumeration_changed
            .authentication
            .sign_in
            .identifier_enumeration_allowed = false;
        let mut session_changed = before.clone();
        session_changed.session.lifetime_hours = 48;

        let protocol = EditableSettingGroup::Protocol;
        let authentication = EditableSettingGroup::Authentication;
        let session = EditableSettingGroup::Session;
        assert_ne!(
            protocol.version(&before),
            protocol.version(&protocol_changed)
        );
        assert_eq!(
            authentication.version(&before),
            authentication.version(&protocol_changed)
        );
        assert_eq!(session.version(&before), session.version(&protocol_changed));
        assert_ne!(
            authentication.version(&before),
            authentication.version(&authentication_changed)
        );
        assert_ne!(
            authentication.version(&before),
            authentication.version(&enumeration_changed)
        );
        assert_ne!(session.version(&before), session.version(&session_changed));
        assert_eq!(protocol.version(&before), protocol.version(&state()));
    }

    fn snapshot_from_state(state: &InstanceSettingsState) -> SettingsSnapshot {
        SettingsSnapshot::default()
            .with_section(&state.app)
            .with_section(&state.installation)
            .with_section(&state.openid_connect)
            .with_section(&state.session)
            .with_section(&state.authentication.password)
            .with_section(&state.authentication.sign_in)
            .with_section(&state.email_delivery)
            .with_section(&state.email_policy)
            .with_section(&EmailTemplatesSettings(state.email_templates.clone()))
    }

    type RecordedUpdate = (EditableSettingGroup, Vec<(String, serde_json::Value)>);

    struct StubSettingRepository {
        snapshot: std::sync::Mutex<SettingsSnapshot>,
        recorded: std::sync::Mutex<Vec<RecordedUpdate>>,
    }

    impl StubSettingRepository {
        fn new(initial: InstanceSettingsState) -> Self {
            Self {
                snapshot: std::sync::Mutex::new(snapshot_from_state(&initial)),
                recorded: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl InstanceSettingRepository for StubSettingRepository {
        async fn load_snapshot(&self) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
            Ok(self.snapshot.lock().unwrap().clone())
        }

        async fn update(
            &self,
            transaction: UpdateInstanceSettingsTransaction,
        ) -> Result<SettingsSnapshot, InstanceSettingRepositoryError> {
            let mut guard = self.snapshot.lock().unwrap();
            let prepared = (transaction.prepare)(&guard)?;
            let pairs = prepared.changes.entries().to_vec();
            *guard = guard.with_changes(&prepared.changes);
            self.recorded
                .lock()
                .unwrap()
                .push((transaction.group, pairs));
            Ok(guard.clone())
        }
    }

    struct NoopRuntimeSettings;

    #[async_trait]
    impl RefreshableSetting for NoopRuntimeSettings {
        fn key(&self) -> &'static str {
            "*"
        }

        async fn refresh_value(&self) -> Result<(), AppError> {
            Ok(())
        }
    }

    fn test_authority() -> ManagementAuthority {
        use identity_domain::{
            authorization::{ActorContext, HumanAuthenticationContext, ManagementScope, RequestId},
            user::UserOid,
        };
        ManagementAuthority::new(
            ActorContext::for_user(
                UserOid::generate(),
                HumanAuthenticationContext::aal2(Some(Timestamp::now())),
                RequestId::new("req-settings-test").unwrap(),
                None,
            ),
            [
                ManagementScope::ProtocolSettingsWrite,
                ManagementScope::AuthenticationSettingsWrite,
                ManagementScope::SessionSettingsWrite,
                ManagementScope::EmailSettingsWrite,
            ]
            .into_iter()
            .collect(),
            identity_domain::client::ClientOid::generate(),
        )
    }

    #[tokio::test]
    async fn update_session_persists_values_rotates_version_and_rejects_out_of_range() {
        let initial = state();
        let expected_version = EditableSettingGroup::Session.version(&initial);
        let repo = Arc::new(StubSettingRepository::new(initial));
        let service = InstanceSettingService::new(repo.clone(), Arc::new(NoopRuntimeSettings));
        let authority = test_authority();

        let bad_cases = [
            (0, 60, 5, 5, "session_lifetime_hours"),
            (168, 4, 5, 5, "elevated_authentication_lifetime_minutes"),
            (168, 60, 61, 5, "recent_authentication_lifetime_minutes"),
            (168, 60, 5, 0, "login_lifetime_minutes"),
        ];
        for (hours, elevated, recent, login, field) in bad_cases {
            let err = service
                .update_session(
                    &authority,
                    UpdateSettingsCommand {
                        settings: SessionSettings {
                            lifetime_hours: hours,
                            elevated_authentication_lifetime_minutes: elevated,
                            recent_authentication_lifetime_minutes: recent,
                            login_lifetime_minutes: login,
                        },
                        expected_version,
                        client_mutation_id: None,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(
                err.code(),
                crate::error::codes::instance::InstanceErrorCode::SettingOutOfRange as u32
            );
            assert_eq!(err.validation().unwrap().fields()[0].field(), field);
        }

        let updated = service
            .update_session(
                &authority,
                UpdateSettingsCommand {
                    settings: SessionSettings {
                        lifetime_hours: 72,
                        elevated_authentication_lifetime_minutes: 30,
                        recent_authentication_lifetime_minutes: 10,
                        login_lifetime_minutes: 15,
                    },
                    expected_version,
                    client_mutation_id: Some("session-1".to_owned()),
                },
            )
            .await
            .unwrap();
        let session = updated.session.settings;
        assert_eq!(session.lifetime_hours, 72);
        assert_eq!(session.elevated_authentication_lifetime_minutes, 30);
        assert_eq!(session.recent_authentication_lifetime_minutes, 10);
        assert_eq!(session.login_lifetime_minutes, 15);
        assert_ne!(updated.session.version, expected_version);
        let recorded = repo.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, EditableSettingGroup::Session);
    }

    #[tokio::test]
    async fn update_protocol_persists_token_lifetimes_and_rejects_out_of_range() {
        let initial = state();
        let expected_version = EditableSettingGroup::Protocol.version(&initial);
        let repo = Arc::new(StubSettingRepository::new(initial));
        let service = InstanceSettingService::new(repo, Arc::new(NoopRuntimeSettings));
        let authority = test_authority();

        let bad_cases = [
            (59, 3_600, 30, 600, "access_token_lifetime_seconds"),
            (3_600, 86_401, 30, 600, "id_token_lifetime_seconds"),
            (3_600, 3_600, 0, 600, "refresh_token_lifetime_days"),
            (3_600, 3_600, 30, 601, "authorization_code_lifetime_seconds"),
        ];
        for (access, id, refresh, code, field) in bad_cases {
            let err = service
                .update_protocol(
                    &authority,
                    UpdateSettingsCommand {
                        settings: OpenIdConnectSettings {
                            tokens: TokenLifetimeSettings {
                                access_token_lifetime_seconds: access,
                                id_token_lifetime_seconds: id,
                                refresh_token_lifetime_days: refresh,
                                authorization_code_lifetime_seconds: code,
                            },
                            ..OpenIdConnectSettings::default()
                        },
                        expected_version,
                        client_mutation_id: None,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.validation().unwrap().fields()[0].field(), field);
        }

        let updated = service
            .update_protocol(
                &authority,
                UpdateSettingsCommand {
                    settings: OpenIdConnectSettings {
                        oauth_version: OAuthProtocolVersion::V2_1,
                        pushed_authorization: PushedAuthorizationSettings {
                            require_pushed_authorization_requests: true,
                            request_ttl_seconds: 120,
                        },
                        device_authorization: DeviceAuthorizationSettings {
                            request_ttl_seconds: 900,
                            polling_interval_seconds: 10,
                        },
                        tokens: TokenLifetimeSettings {
                            access_token_lifetime_seconds: 1_800,
                            id_token_lifetime_seconds: 900,
                            refresh_token_lifetime_days: 14,
                            authorization_code_lifetime_seconds: 120,
                        },
                        ..OpenIdConnectSettings::default()
                    },
                    expected_version,
                    client_mutation_id: None,
                },
            )
            .await
            .unwrap();
        let protocol = updated.protocol.settings;
        assert_eq!(protocol.oauth_version, OAuthProtocolVersion::V2_1);
        assert!(
            protocol
                .pushed_authorization
                .require_pushed_authorization_requests
        );
        assert_eq!(protocol.device_authorization.request_ttl_seconds, 900);
        assert_eq!(protocol.tokens.access_token_lifetime_seconds, 1_800);
        assert_eq!(protocol.tokens.id_token_lifetime_seconds, 900);
        assert_eq!(protocol.tokens.refresh_token_lifetime_days, 14);
        assert_eq!(protocol.tokens.authorization_code_lifetime_seconds, 120);
        assert_ne!(updated.protocol.version, expected_version);
    }

    #[tokio::test]
    async fn update_authentication_persists_lockout_and_min_length_and_rejects_out_of_range() {
        let initial = state();
        let expected_version = EditableSettingGroup::Authentication.version(&initial);
        let initial_password = initial.authentication.password.clone();
        let repo = Arc::new(StubSettingRepository::new(initial));
        let service = InstanceSettingService::new(repo, Arc::new(NoopRuntimeSettings));
        let authority = test_authority();

        let bad_cases = [
            (14, 5, 15, "password_min_length"),
            (15, 2, 15, "max_failed_attempts"),
            (15, 5, 1_441, "lockout_duration_minutes"),
        ];
        for (min_length, max_attempts, lockout_minutes, field) in bad_cases {
            let err = service
                .update_authentication(
                    &authority,
                    UpdateSettingsCommand {
                        settings: AuthenticationSettings {
                            password: PasswordSettings {
                                min_length,
                                ..initial_password.clone()
                            },
                            sign_in: SignInSettings {
                                max_failed_attempts: max_attempts,
                                lockout_duration_minutes: lockout_minutes,
                                ..SignInSettings::default()
                            },
                        },
                        expected_version,
                        client_mutation_id: None,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err.validation().unwrap().fields()[0].field(), field);
        }

        let updated = service
            .update_authentication(
                &authority,
                UpdateSettingsCommand {
                    settings: AuthenticationSettings {
                        password: PasswordSettings {
                            max_age_days: 90,
                            history_count: 3,
                            min_length: 16,
                            ..initial_password
                        },
                        sign_in: SignInSettings {
                            identifier_enumeration_allowed: false,
                            max_failed_attempts: 8,
                            lockout_duration_minutes: 30,
                            ..SignInSettings::default()
                        },
                    },
                    expected_version,
                    client_mutation_id: None,
                },
            )
            .await
            .unwrap();
        let authentication = updated.authentication.settings;
        assert_eq!(authentication.password.min_length, 16);
        assert_eq!(authentication.sign_in.max_failed_attempts, 8);
        assert_eq!(authentication.sign_in.lockout_duration_minutes, 30);
        assert_ne!(updated.authentication.version, expected_version);
    }

    #[tokio::test]
    async fn update_email_policy_persists_values_rotates_version_and_rejects_out_of_range() {
        let initial = state();
        let expected_version = EditableSettingGroup::EmailPolicy.version(&initial);
        let repo = Arc::new(StubSettingRepository::new(initial));
        let service = InstanceSettingService::new(repo.clone(), Arc::new(NoopRuntimeSettings));
        let authority = test_authority();

        let err = service
            .update_email_policy(
                &authority,
                UpdateSettingsCommand {
                    settings: EmailPolicySettings {
                        sign_in_code_lifetime_minutes: 0,
                        ..EmailPolicySettings::default()
                    },
                    expected_version,
                    client_mutation_id: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            crate::error::codes::instance::InstanceErrorCode::SettingOutOfRange as u32
        );
        assert_eq!(
            err.validation().unwrap().fields()[0].field(),
            "sign_in_code_lifetime_minutes"
        );

        let settings = EmailPolicySettings {
            sign_in_code_lifetime_minutes: 20,
            password_reset_lifetime_minutes: 30,
            registration_lifetime_minutes: 45,
            email_verification_lifetime_hours: 48,
            user_invitation_lifetime_days: 14,
            resend_interval_seconds: 90,
            login_max_sends: 8,
            verification_max_sends: 10,
            verification_send_window_hours: 12,
        };
        let updated = service
            .update_email_policy(
                &authority,
                UpdateSettingsCommand {
                    settings,
                    expected_version,
                    client_mutation_id: Some("email-policy-1".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.policy.settings, settings);
        assert_ne!(updated.policy.version, expected_version);
        let recorded = repo.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, EditableSettingGroup::EmailPolicy);
    }

    #[test]
    fn email_audit_record_redacts_secrets_and_marks_secret_change() {
        use identity_domain::secret::SecretRef;

        use crate::setting::SmtpAuthentication;

        let reference = SecretRef::generate();
        let before = state();
        let mut after = before.clone();
        after.email_delivery.enabled = true;
        after.email_delivery.host = "smtp.example.test".to_owned();
        after.email_delivery.sender_address = "identity@example.test".to_owned();
        after.email_delivery.authentication = SmtpAuthentication::Password {
            username: "mailer".to_owned(),
            password: reference.into(),
        };

        let record = EditableSettingGroup::Email.audit_record(&before, &after);
        let serialized = format!("{:?}", record.changes);
        assert!(serialized.contains("smtp.example.test"), "{serialized}");
        assert!(serialized.contains("[redacted]"), "{serialized}");
        assert!(
            !serialized.contains(&reference.as_uuid().to_string()),
            "{serialized}"
        );
    }
}
