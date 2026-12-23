use std::borrow::Cow;

use identity_domain::{audit::AuditAction, authorization::ManagementScope};

use super::OpenIdConnectSettings;
use crate::{
    authorization::ManagementAuthority,
    error::AppError,
    setting::{
        SettingChanges, SettingGroup, SettingSection, SettingsEditor, SettingsSnapshot,
        management::{InstanceSettingsView, UpdateSettingsCommand},
    },
};

/// The instance-wide OAuth and OpenID Connect protocol defaults.
#[derive(Debug, Clone, Copy)]
pub struct ProtocolSettingsGroup;

impl SettingGroup for ProtocolSettingsGroup {
    type Value = OpenIdConnectSettings;

    fn name(self) -> Cow<'static, str> {
        "protocol".into()
    }

    fn audit_action(self) -> AuditAction {
        AuditAction::SettingProtocolUpdate
    }

    fn write_scope(self) -> ManagementScope {
        ManagementScope::ProtocolSettingsWrite
    }

    fn value(self, snapshot: &SettingsSnapshot) -> Self::Value {
        snapshot.section()
    }
}

/// Edits the protocol defaults.
pub struct ProtocolSettingsService {
    editor: SettingsEditor,
}

impl ProtocolSettingsService {
    #[must_use]
    pub const fn new(editor: SettingsEditor) -> Self {
        Self { editor }
    }

    #[tracing::instrument(skip_all, name = "setting.protocol.update")]
    pub async fn update(
        &self,
        authority: &ManagementAuthority,
        command: UpdateSettingsCommand<OpenIdConnectSettings>,
    ) -> Result<InstanceSettingsView, AppError> {
        let next = command.settings;
        let snapshot = self
            .editor
            .update(
                authority,
                ProtocolSettingsGroup,
                command.expected_version,
                command.client_mutation_id.as_deref(),
                move || {
                    next.validate()?;
                    Ok(move |current: &SettingsSnapshot| {
                        // The default signing algorithm is chosen with the keys.
                        let mut merged = next;
                        merged.default_signing_algorithm = current
                            .section::<OpenIdConnectSettings>()
                            .default_signing_algorithm;
                        Ok(SettingChanges::default().set_section(&merged)?)
                    })
                },
            )
            .await?;
        Ok(InstanceSettingsView::from(&snapshot))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use identity_domain::client::OAuthProtocolVersion;

    use super::*;
    use crate::{
        openid_connect::settings::{
            DeviceAuthorizationSettings, PushedAuthorizationSettings, TokenLifetimeSettings,
        },
        setting::test_support::{StubSettingRepository, authority},
    };

    #[tokio::test]
    async fn update_protocol_persists_token_lifetimes_and_rejects_out_of_range() {
        let repository = Arc::new(StubSettingRepository::default());
        let expected_version = ProtocolSettingsGroup.version(&SettingsSnapshot::default());
        let service = ProtocolSettingsService::new(repository.editor());
        let authority = authority();

        let bad_cases = [
            (59, 3_600, 30, 600, "access_token_lifetime_seconds"),
            (3_600, 86_401, 30, 600, "id_token_lifetime_seconds"),
            (3_600, 3_600, 0, 600, "refresh_token_lifetime_days"),
            (3_600, 3_600, 30, 601, "authorization_code_lifetime_seconds"),
        ];
        for (access, id, refresh, code, field) in bad_cases {
            let err = service
                .update(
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
            .update(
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
}
