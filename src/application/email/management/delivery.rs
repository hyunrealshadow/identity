//! Checking new delivery settings, sealing the secrets entered with them and
//! describing the change for the audit log.

use identity_domain::secret::{HoldsSecret, SealedSecret, SecretError, SecretPurpose};
use serde_json::Value;
use url::Url;
use uuid::Uuid;

use crate::{
    email::settings::{
        EmailDeliverySettings, EmailSecretRef, SMTP_AUTHENTICATION_KEY, SmtpAuthentication,
        SmtpSecurity, Xoauth2Grant, Xoauth2Settings,
    },
    error::{AppError, codes::instance},
    secret::SecretSealer,
    setting::binding::SettingSecretChange,
};

pub(super) const MAX_HOST_LENGTH: usize = 253;
const MAX_FIELD_LENGTH: usize = 2_048;
const MAX_SECRET_LENGTH: usize = 8_192;

/// The delivery settings as audited: secrets are redacted, so neither their
/// values nor their references are written to the audit journal.
#[must_use]
pub fn email_delivery_audit_values(settings: &EmailDeliverySettings) -> Value {
    fn redact(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    if matches!(
                        name.as_str(),
                        "password" | "client_secret" | "refresh_token"
                    ) && !field.is_null()
                    {
                        *field = Value::String("[redacted]".to_owned());
                    } else {
                        redact(field);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(redact),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(settings).unwrap_or(Value::Null);
    redact(&mut value);
    value
}

pub(super) fn has_secret(authentication: &SmtpAuthentication) -> bool {
    match authentication {
        SmtpAuthentication::None => false,
        SmtpAuthentication::Password { .. } => true,
        SmtpAuthentication::Xoauth2(oauth) => {
            oauth.client_secret.is_some() || oauth.refresh_token.is_some()
        }
    }
}

/// Whether any SMTP authentication secret was added, replaced, or removed.
/// A secret gets a new reference only when a new value is entered, so a
/// changed reference means one was entered, whatever its value.
#[must_use]
pub fn email_delivery_secrets_changed(
    before: &EmailDeliverySettings,
    after: &EmailDeliverySettings,
) -> bool {
    match (&before.authentication, &after.authentication) {
        (
            SmtpAuthentication::Password { password: a, .. },
            SmtpAuthentication::Password { password: b, .. },
        ) => a != b,
        (SmtpAuthentication::Xoauth2(a), SmtpAuthentication::Xoauth2(b)) => {
            a.client_secret != b.client_secret || a.refresh_token != b.refresh_token
        }
        (a, b) => has_secret(a) || has_secret(b),
    }
}

/// SMTP authentication to store. A `None` secret keeps the stored one when
/// the method has not changed.
#[derive(Debug, Clone)]
pub enum EmailAuthenticationInput {
    None,
    Password {
        username: String,
        password: Option<String>,
    },
    Xoauth2 {
        username: String,
        token_endpoint: String,
        client_id: String,
        client_secret: Option<String>,
        grant: Xoauth2Grant,
        refresh_token: Option<String>,
        scope: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct UpdateEmailDeliveryCommand {
    pub enabled: bool,
    pub host: String,
    pub port: i64,
    pub security: SmtpSecurity,
    pub sender_address: String,
    pub sender_name: Option<String>,
    pub authentication: EmailAuthenticationInput,
    pub expected_version: Uuid,
    pub client_mutation_id: Option<String>,
}

pub(super) fn invalid(error: impl Into<AppError>, field: &str) -> AppError {
    error.into().with_field(field.to_owned())
}

pub(super) fn trimmed(value: &str) -> String {
    value.trim().to_owned()
}

pub(super) fn optional(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

pub(super) fn check_length(value: &str, max: usize, field: &str) -> Result<(), AppError> {
    if value.chars().count() > max {
        return Err(instance::error::EmailTemplateTooLong::new(max).with_field(field.to_owned()));
    }
    Ok(())
}

pub(super) fn required(value: &str, field: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(invalid(instance::error::EmailSettingRequired, field));
    }
    check_length(value, MAX_FIELD_LENGTH, field)
}

pub(super) fn check_token_endpoint(value: &str) -> Result<(), AppError> {
    let field = "authentication.tokenEndpoint";
    required(value, field)?;
    let url = Url::parse(value)
        .map_err(|_| invalid(instance::error::InvalidEmailTokenEndpoint, field))?;
    // Plain HTTP only reaches a token endpoint on this machine.
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(invalid(instance::error::InvalidEmailTokenEndpoint, field));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(invalid(instance::error::InvalidEmailTokenEndpoint, field));
    }
    Ok(())
}

/// The authentication with each newly entered secret checked.
pub(super) enum PreparedAuthentication {
    None,
    Password {
        username: String,
        password: Option<String>,
    },
    Xoauth2 {
        settings: Xoauth2Settings<EnteredSecret>,
        client_secret: Option<String>,
        refresh_token: Option<String>,
    },
}

/// A secret of the authentication to store: the stored one kept, or a value
/// entered now.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum EnteredSecret {
    Kept(EmailSecretRef),
    New(String),
}

impl PreparedAuthentication {
    /// Combine with the stored authentication: secrets left out keep their
    /// stored value while the method stays the same.
    pub(super) fn resolve(
        self,
        stored: &SmtpAuthentication,
    ) -> Result<SmtpAuthentication<EnteredSecret>, AppError> {
        let entered = |value: Option<String>, stored: Option<&EmailSecretRef>| {
            value
                .map(EnteredSecret::New)
                .or_else(|| stored.copied().map(EnteredSecret::Kept))
        };
        match self {
            Self::None => Ok(SmtpAuthentication::None),
            Self::Password { username, password } => {
                let stored = match stored {
                    SmtpAuthentication::Password { password, .. } => Some(password),
                    _ => None,
                };
                let password = entered(password, stored).ok_or_else(|| {
                    invalid(
                        instance::error::EmailSettingRequired,
                        "authentication.password",
                    )
                })?;
                Ok(SmtpAuthentication::Password { username, password })
            }
            Self::Xoauth2 {
                mut settings,
                client_secret,
                refresh_token,
            } => {
                let stored = match stored {
                    SmtpAuthentication::Xoauth2(stored) => Some(stored),
                    _ => None,
                };
                settings.client_secret = entered(
                    client_secret,
                    stored.and_then(|stored| stored.client_secret.as_ref()),
                );
                settings.refresh_token = match settings.grant {
                    Xoauth2Grant::ClientCredentials => None,
                    Xoauth2Grant::RefreshToken => Some(
                        entered(
                            refresh_token,
                            stored.and_then(|stored| stored.refresh_token.as_ref()),
                        )
                        .ok_or_else(|| {
                            invalid(
                                instance::error::EmailSettingRequired,
                                "authentication.refreshToken",
                            )
                        })?,
                    ),
                };
                Ok(SmtpAuthentication::Xoauth2(settings))
            }
        }
    }
}

/// The authentication to store, holding each secret as a reference: kept
/// secrets keep theirs, and each entered value is sealed for `owner_oid`,
/// the row the authentication is stored in, under a new one. Returns it with
/// the secrets it starts referencing and the stored ones it stops
/// referencing.
pub(super) fn seal_entered(
    sealer: &SecretSealer,
    owner_oid: Uuid,
    stored: &SmtpAuthentication,
    next: SmtpAuthentication<EnteredSecret>,
) -> Result<(SmtpAuthentication, SettingSecretChange), SecretError> {
    let mut sealed: Vec<SealedSecret> = Vec::new();
    let next = next.try_map_secrets(|purpose, secret| match secret {
        EnteredSecret::Kept(reference) => Ok(reference),
        EnteredSecret::New(value) => {
            let secret = sealer.seal(purpose.owner(owner_oid), purpose, value.as_bytes())?;
            let reference = secret.reference.into();
            sealed.push(secret);
            Ok(reference)
        }
    })?;
    let kept = next.secrets();
    let detached = stored
        .secrets()
        .into_iter()
        .filter(|held| !kept.contains(held))
        .map(|(purpose, reference)| (purpose, reference.into()))
        .collect::<Vec<(SecretPurpose, _)>>();
    Ok((
        next,
        SettingSecretChange {
            key: SMTP_AUTHENTICATION_KEY.to_owned(),
            row_oid: owner_oid,
            stored: sealed,
            detached,
        },
    ))
}

pub(super) fn check_secret(
    secret: Option<String>,
    field: &str,
) -> Result<Option<String>, AppError> {
    let Some(secret) = secret.filter(|secret| !secret.is_empty()) else {
        return Ok(None);
    };
    if secret.len() > MAX_SECRET_LENGTH {
        return Err(
            instance::error::EmailTemplateTooLong::new(MAX_SECRET_LENGTH)
                .with_field(field.to_owned()),
        );
    }
    Ok(Some(secret))
}

pub(super) fn prepare_authentication(
    input: EmailAuthenticationInput,
) -> Result<PreparedAuthentication, AppError> {
    Ok(match input {
        EmailAuthenticationInput::None => PreparedAuthentication::None,
        EmailAuthenticationInput::Password { username, password } => {
            let username = trimmed(&username);
            required(&username, "authentication.username")?;
            PreparedAuthentication::Password {
                username,
                password: check_secret(password, "authentication.password")?,
            }
        }
        EmailAuthenticationInput::Xoauth2 {
            username,
            token_endpoint,
            client_id,
            client_secret,
            grant,
            refresh_token,
            scope,
        } => {
            let username = trimmed(&username);
            required(&username, "authentication.username")?;
            let token_endpoint = trimmed(&token_endpoint);
            check_token_endpoint(&token_endpoint)?;
            let client_id = trimmed(&client_id);
            required(&client_id, "authentication.clientId")?;
            let scope = optional(scope);
            if let Some(scope) = &scope {
                check_length(scope, MAX_FIELD_LENGTH, "authentication.scope")?;
            }
            PreparedAuthentication::Xoauth2 {
                settings: Xoauth2Settings {
                    username,
                    token_endpoint,
                    client_id,
                    client_secret: None,
                    grant,
                    refresh_token: None,
                    scope,
                },
                client_secret: check_secret(client_secret, "authentication.clientSecret")?,
                refresh_token: match grant {
                    Xoauth2Grant::RefreshToken => {
                        check_secret(refresh_token, "authentication.refreshToken")?
                    }
                    Xoauth2Grant::ClientCredentials => None,
                },
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::hold_email_delivery_secrets;

    use identity_domain::secret::{SecretOwnerKind, SecretRef};

    use crate::secret::testing::test_sealer;

    fn reference(value: u128) -> EmailSecretRef {
        SecretRef::from_uuid(Uuid::from_u128(value)).into()
    }

    const STORED_SECRET: u128 = 1;
    const STORED_REFRESH: u128 = 2;

    fn kept(value: u128) -> Option<EnteredSecret> {
        Some(EnteredSecret::Kept(reference(value)))
    }

    fn stored_oauth() -> SmtpAuthentication {
        SmtpAuthentication::Xoauth2(Xoauth2Settings {
            username: "mailer@example.com".to_owned(),
            token_endpoint: "https://login.example.com/token".to_owned(),
            client_id: "client".to_owned(),
            client_secret: Some(reference(STORED_SECRET)),
            grant: Xoauth2Grant::RefreshToken,
            refresh_token: Some(reference(STORED_REFRESH)),
            scope: None,
        })
    }

    fn oauth_input(grant: Xoauth2Grant) -> PreparedAuthentication {
        PreparedAuthentication::Xoauth2 {
            settings: Xoauth2Settings {
                username: "mailer@example.com".to_owned(),
                token_endpoint: "https://login.example.com/token".to_owned(),
                client_id: "client".to_owned(),
                client_secret: None,
                grant,
                refresh_token: None,
                scope: None,
            },
            client_secret: None,
            refresh_token: None,
        }
    }

    #[test]
    fn omitted_secrets_keep_the_stored_ones_only_for_the_same_method() {
        let SmtpAuthentication::Xoauth2(kept) = oauth_input(Xoauth2Grant::RefreshToken)
            .resolve(&stored_oauth())
            .unwrap()
        else {
            panic!("expected XOAUTH2");
        };
        assert!(kept.client_secret == self::kept(STORED_SECRET));
        assert!(kept.refresh_token == self::kept(STORED_REFRESH));

        let switched = PreparedAuthentication::Password {
            username: "mailer".to_owned(),
            password: None,
        }
        .resolve(&stored_oauth())
        .unwrap_err();
        assert_eq!(
            switched.code(),
            instance::InstanceErrorCode::EmailSettingRequired as u32
        );

        let missing_refresh = oauth_input(Xoauth2Grant::RefreshToken)
            .resolve(&SmtpAuthentication::None)
            .unwrap_err();
        assert_eq!(
            missing_refresh.code(),
            instance::InstanceErrorCode::EmailSettingRequired as u32
        );
    }

    #[test]
    fn client_credentials_drops_a_stored_refresh_token() {
        let SmtpAuthentication::Xoauth2(next) = oauth_input(Xoauth2Grant::ClientCredentials)
            .resolve(&stored_oauth())
            .unwrap()
        else {
            panic!("expected XOAUTH2");
        };
        assert!(next.refresh_token.is_none());
        assert!(next.client_secret == kept(STORED_SECRET));
    }

    #[test]
    fn an_entered_secret_is_sealed_for_the_row_and_replaces_the_stored_one() {
        let sealer = test_sealer();
        let row = Uuid::from_u128(77);
        let stored = SmtpAuthentication::Password {
            username: "mailer".to_owned(),
            password: reference(STORED_SECRET),
        };
        let entered = PreparedAuthentication::Password {
            username: "mailer".to_owned(),
            password: Some("new-password".to_owned()),
        }
        .resolve(&stored)
        .unwrap();

        let (next, change) = seal_entered(&sealer, row, &stored, entered).unwrap();

        let SmtpAuthentication::Password { password, .. } = &next else {
            panic!("expected a password");
        };
        let [sealed] = change.stored.as_slice() else {
            panic!("expected one sealed secret");
        };
        assert_eq!(SecretRef::from(*password), sealed.reference);
        assert_eq!(sealed.owner.kind, SecretOwnerKind::Setting);
        assert_eq!(sealed.owner.oid, row);
        assert_eq!(sealed.purpose, SecretPurpose::SmtpPassword);
        assert_eq!(change.key, SMTP_AUTHENTICATION_KEY);
        assert_eq!(change.row_oid, row);
        assert_eq!(
            change.detached,
            vec![(SecretPurpose::SmtpPassword, reference(STORED_SECRET).into())]
        );
        let opened = sealer
            .open_record(
                row,
                hold_email_delivery_secrets(
                    EmailDeliverySettings {
                        authentication: next,
                        ..EmailDeliverySettings::default()
                    },
                    &change.stored,
                ),
            )
            .unwrap();
        assert_eq!(
            opened.authentication.secrets(),
            vec![(SecretPurpose::SmtpPassword, "new-password".to_owned())]
        );
    }

    #[test]
    fn kept_secrets_are_not_sealed_again_and_dropped_ones_are_detached() {
        let sealer = test_sealer();
        let row = Uuid::from_u128(77);
        let stored = stored_oauth();

        let (unchanged, change) = seal_entered(
            &sealer,
            row,
            &stored,
            oauth_input(Xoauth2Grant::RefreshToken)
                .resolve(&stored)
                .unwrap(),
        )
        .unwrap();
        assert!(unchanged == stored);
        assert!(change.stored.is_empty() && change.detached.is_empty());

        let (_, change) = seal_entered(
            &sealer,
            row,
            &stored,
            oauth_input(Xoauth2Grant::ClientCredentials)
                .resolve(&stored)
                .unwrap(),
        )
        .unwrap();
        assert!(change.stored.is_empty());
        assert_eq!(
            change.detached,
            vec![(
                SecretPurpose::SmtpOauthRefreshToken,
                reference(STORED_REFRESH).into()
            )]
        );

        let (none, change) = seal_entered(
            &sealer,
            row,
            &stored,
            PreparedAuthentication::None.resolve(&stored).unwrap(),
        )
        .unwrap();
        assert!(none == SmtpAuthentication::None);
        assert_eq!(change.detached.len(), 2);
    }

    #[test]
    fn audited_delivery_values_redact_secrets_and_detect_secret_changes() {
        let before = EmailDeliverySettings {
            authentication: SmtpAuthentication::Password {
                username: "mailer".to_owned(),
                password: reference(1),
            },
            ..EmailDeliverySettings::default()
        };
        let same_secret = EmailDeliverySettings {
            host: "smtp.example.com".to_owned(),
            ..before.clone()
        };
        let replaced_secret = EmailDeliverySettings {
            authentication: SmtpAuthentication::Password {
                username: "mailer".to_owned(),
                password: reference(2),
            },
            ..EmailDeliverySettings::default()
        };
        let audited = email_delivery_audit_values(&before).to_string();
        assert!(!audited.contains(&Uuid::from_u128(1).to_string()));
        assert!(audited.contains("[redacted]"));
        assert!(audited.contains("mailer"));
        assert!(!email_delivery_secrets_changed(&before, &same_secret));
        assert!(email_delivery_secrets_changed(&before, &replaced_secret));
    }

    #[test]
    fn token_endpoints_must_use_https_off_this_machine() {
        assert!(check_token_endpoint("https://oauth2.example.com/token").is_ok());
        assert!(check_token_endpoint("http://localhost:8080/token").is_ok());
        assert!(check_token_endpoint("http://oauth2.example.com/token").is_err());
        assert!(check_token_endpoint("https://user:pass@example.com/token").is_err());
        assert!(check_token_endpoint("token").is_err());
    }
}
