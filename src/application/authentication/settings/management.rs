use std::borrow::Cow;

use identity_domain::{audit::AuditAction, authorization::ManagementScope};

use serde::Serialize;

use super::{PasswordSettings, SessionSettings, SignInSettings};
use crate::{
    authorization::ManagementAuthority,
    email::settings::EmailDeliverySettings,
    error::{AppError, codes::instance},
    setting::{
        SettingChanges, SettingGroup, SettingSection, SettingsEditor, SettingsSnapshot,
        management::{InstanceSettingsView, UpdateSettingsCommand},
    },
};

/// The password and sign-in settings edited as one group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthenticationSettings {
    pub password: PasswordSettings,
    pub sign_in: SignInSettings,
}

/// The password policy and the sign-in rules.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticationSettingsGroup;

impl SettingGroup for AuthenticationSettingsGroup {
    type Value = AuthenticationSettings;

    fn name(self) -> Cow<'static, str> {
        "authentication".into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingAuthenticationUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::AuthenticationSettingsWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        AuthenticationSettings {
            password: snapshot.section(),
            sign_in: snapshot.section(),
        }
    }
}

/// Session, sign-in flow and recent authentication lifetimes.
#[derive(Debug, Clone, Copy)]
pub struct SessionSettingsGroup;

impl SettingGroup for SessionSettingsGroup {
    type Value = SessionSettings;

    fn name(self) -> Cow<'static, str> {
        "session".into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingSessionUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::SessionSettingsWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        snapshot.section()
    }
}

/// Edits the password, sign-in and session settings.
pub struct AuthenticationSettingsService {
    editor: SettingsEditor,
}

impl AuthenticationSettingsService {
    #[must_use]
    pub const fn new(editor: SettingsEditor) -> Self {
        Self { editor }
    }

    #[tracing::instrument(skip_all, name = "setting.authentication.update")]
    pub async fn update(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<AuthenticationSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let next = command.settings;
        let snapshot = self
            .editor
            .update(
                authority,
                AuthenticationSettingsGroup,
                command.expected_version,
                command.client_mutation_id.as_deref(),
                move || {
                    next.password.validate()?;
                    next.sign_in.validate()?;
                    Ok(move |current: &SettingsSnapshot| {
                        check_email_options(&next.sign_in, current)?;
                        Ok(SettingChanges::default()
                            .set_section(&next.password)?
                            .set_section(&next.sign_in)?)
                    })
                },
            )
            .await?;
        Ok(InstanceSettingsView::from(&snapshot))
    }

    #[tracing::instrument(skip_all, name = "setting.session.update")]
    pub async fn update_session(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<SessionSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let next = command.settings;
        let snapshot =
            self.editor
                .update(
                    authority,
                    SessionSettingsGroup,
                    command.expected_version,
                    command.client_mutation_id.as_deref(),
                    move || {
                        next.validate()?;
                        Ok(move |_: &SettingsSnapshot| {
                            Ok(SettingChanges::default().set_section(&next)?)
                        })
                    },
                )
                .await?;
        Ok(InstanceSettingsView::from(&snapshot))
    }
}

/// Turning on a sign-in option that sends email needs a way to send it. Once
/// on, it stays saved if delivery is later turned off; it is then simply not
/// offered.
fn check_email_options(next: &SignInSettings, current: &SettingsSnapshot) -> Result<(), AppError> {
    if current.section::<EmailDeliverySettings>().is_configured() {
        return Ok(());
    }
    let stored = current.section::<SignInSettings>();
    for (enabled, was_enabled, field) in [
        (
            next.email_sign_in_enabled,
            stored.email_sign_in_enabled,
            "email_sign_in_enabled",
        ),
        (
            next.password_reset_enabled,
            stored.password_reset_enabled,
            "password_reset_enabled",
        ),
        (
            next.registration_enabled,
            stored.registration_enabled,
            "registration_enabled",
        ),
    ] {
        if enabled && !was_enabled {
            return Err(instance::error::EmailDeliveryNotConfigured.with_field(field));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{
        openid_connect::settings::{OpenIdConnectSettings, ProtocolSettingsGroup},
        setting::test_support::{StubSettingRepository, authority},
    };

    #[test]
    fn a_group_version_changes_only_with_its_own_values() {
        let before = SettingsSnapshot::default();
        let mut protocol = OpenIdConnectSettings::default();
        protocol.dynamic_registration.enabled = true;
        let protocol_changed = before.clone().with_section(&protocol);
        let password_changed = before.clone().with_section(&PasswordSettings {
            breached_check_enabled: false,
            ..PasswordSettings::default()
        });
        let sign_in_changed = before.clone().with_section(&SignInSettings {
            identifier_enumeration_allowed: false,
            ..SignInSettings::default()
        });
        let session_changed = before.clone().with_section(&SessionSettings {
            lifetime_hours: 48,
            ..SessionSettings::default()
        });

        let protocol = |snapshot| ProtocolSettingsGroup.version(snapshot);
        let authentication = |snapshot| AuthenticationSettingsGroup.version(snapshot);
        let session = |snapshot| SessionSettingsGroup.version(snapshot);
        assert_ne!(protocol(&before), protocol(&protocol_changed));
        assert_eq!(authentication(&before), authentication(&protocol_changed));
        assert_eq!(session(&before), session(&protocol_changed));
        assert_ne!(authentication(&before), authentication(&password_changed));
        assert_ne!(authentication(&before), authentication(&sign_in_changed));
        assert_ne!(session(&before), session(&session_changed));
        assert_eq!(protocol(&before), protocol(&SettingsSnapshot::default()));
    }

    #[tokio::test]
    async fn update_session_persists_values_rotates_version_and_rejects_out_of_range() {
        let repository = Arc::new(StubSettingRepository::default());
        let expected_version = SessionSettingsGroup.version(&SettingsSnapshot::default());
        let service = AuthenticationSettingsService::new(repository.editor());
        let authority = authority();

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
        let recorded = repository.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0], SessionSettingsGroup.name());
    }

    #[tokio::test]
    async fn update_authentication_persists_lockout_and_min_length_and_rejects_out_of_range() {
        let repository = Arc::new(StubSettingRepository::default());
        let expected_version = AuthenticationSettingsGroup.version(&SettingsSnapshot::default());
        let initial_password = PasswordSettings::default();
        let service = AuthenticationSettingsService::new(repository.editor());
        let authority = authority();

        let bad_cases = [
            (14, 5, 15, "password_min_length"),
            (15, 2, 15, "max_failed_attempts"),
            (15, 5, 1_441, "lockout_duration_minutes"),
        ];
        for (min_length, max_attempts, lockout_minutes, field) in bad_cases {
            let err = service
                .update(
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
            .update(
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
}
