//! The email delivery settings in force, with their secrets opened.
//!
//! Every refresh reads the whole `email.delivery` prefix and the secrets its
//! row owns in one statement and builds the settings to send with from that
//! alone, so a new server is never paired with an older credential. Settings
//! whose secret cannot be opened are put in force as unavailable: nothing is
//! sent rather than falling back to what they replaced. While the stored
//! settings and the references they hold stay the same, the opened settings
//! are kept as they are, so rewrapping a secret rebuilds nothing.

use std::sync::Arc;

use async_trait::async_trait;
use identity_application::{
    email::{
        EmailDelivery, EmailDeliverySource, hold_email_delivery_secrets, open_email_delivery,
        settings::EmailDeliverySettings,
    },
    error::AppError,
    secret::SecretSealer,
    setting::{binding::decode_section_from_values, runtime::RefreshableSetting},
};
use sea_orm::DatabaseConnection;
use uuid::Uuid;

use crate::database::repository::setting::{StoredEmailDelivery, load_email_delivery};
use crate::settings::cache::ReloadableCache;

/// Reads the stored delivery settings with their secrets.
#[async_trait]
pub(crate) trait EmailDeliveryStore: Send + Sync {
    async fn load(&self) -> Result<StoredEmailDelivery, AppError>;
}

struct PgEmailDeliveryStore(DatabaseConnection);

#[async_trait]
impl EmailDeliveryStore for PgEmailDeliveryStore {
    async fn load(&self) -> Result<StoredEmailDelivery, AppError> {
        load_email_delivery(&self.0).await
    }
}

#[derive(Debug, Clone, PartialEq)]
struct OpenedDelivery {
    /// The stored settings and the row owning their secrets, as opened;
    /// `None` when they could not be read.
    source: Option<(EmailDeliverySettings, Option<Uuid>)>,
    delivery: Arc<EmailDelivery>,
}

pub struct CachedEmailDelivery {
    store: Arc<dyn EmailDeliveryStore>,
    sealer: Arc<SecretSealer>,
    cache: ReloadableCache<OpenedDelivery>,
}

impl CachedEmailDelivery {
    /// Loads the stored settings. Fails only when they cannot be read from
    /// the database; settings that cannot be opened start unavailable.
    pub async fn new(db: DatabaseConnection, sealer: Arc<SecretSealer>) -> Result<Self, AppError> {
        let cached = Self::from_store(Arc::new(PgEmailDeliveryStore(db)), sealer);
        cached.refresh().await?;
        Ok(cached)
    }

    pub(crate) fn from_store(
        store: Arc<dyn EmailDeliveryStore>,
        sealer: Arc<SecretSealer>,
    ) -> Self {
        Self {
            store,
            sealer,
            cache: ReloadableCache::new(OpenedDelivery {
                source: Some((EmailDeliverySettings::default(), None)),
                delivery: Arc::new(EmailDelivery::Ready(Box::default())),
            }),
        }
    }

    async fn open(&self) -> Result<OpenedDelivery, AppError> {
        let stored = self.store.load().await?;
        let settings = match decode_section_from_values::<EmailDeliverySettings>(&stored.values) {
            Ok(settings) => settings,
            Err(error) => {
                tracing::error!(error = %error, "stored email delivery settings cannot be read");
                return Ok(OpenedDelivery {
                    source: None,
                    delivery: Arc::new(EmailDelivery::Unavailable),
                });
            }
        };
        let source = Some((settings.clone(), stored.owner_oid));
        let current = self.cache.current();
        if current.source == source {
            return Ok(OpenedDelivery::clone(&current));
        }
        Ok(OpenedDelivery {
            source,
            delivery: Arc::new(open_email_delivery(
                &self.sealer,
                stored.owner_oid,
                hold_email_delivery_secrets(settings, &stored.secrets),
            )),
        })
    }

    async fn refresh(&self) -> Result<(), AppError> {
        self.cache.refresh_with(|| self.open()).await?;
        Ok(())
    }
}

#[async_trait]
impl EmailDeliverySource for CachedEmailDelivery {
    fn current(&self) -> Arc<EmailDelivery> {
        Arc::clone(&self.cache.current().delivery)
    }

    async fn reload(&self) -> Result<Arc<EmailDelivery>, AppError> {
        self.refresh().await?;
        Ok(self.current())
    }
}

#[async_trait]
impl RefreshableSetting for CachedEmailDelivery {
    fn key(&self) -> &'static str {
        "runtime.email_delivery"
    }

    async fn refresh_value(&self) -> Result<(), AppError> {
        self.refresh().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use identity_application::{
        email::settings::{SMTP_AUTHENTICATION_KEY, SmtpAuthentication},
        error::AppError,
    };
    use identity_domain::secret::{SealedSecret, SecretPurpose};
    use serde_json::json;

    use super::*;
    use crate::secret::ephemeral_secret_sealer;

    #[derive(Default)]
    struct StubStore {
        stored: Mutex<Option<Result<StoredEmailDelivery, ()>>>,
    }

    impl StubStore {
        fn put(&self, stored: Result<StoredEmailDelivery, ()>) {
            *self.stored.lock().unwrap() = Some(stored);
        }
    }

    #[async_trait]
    impl EmailDeliveryStore for StubStore {
        async fn load(&self) -> Result<StoredEmailDelivery, AppError> {
            match self.stored.lock().unwrap().take().expect("stored settings") {
                Ok(stored) => Ok(stored),
                Err(()) => Err(AppError::internal(std::io::Error::other("unreachable"))),
            }
        }
    }

    const ROW: Uuid = Uuid::from_u128(7);

    fn sealed_password(sealer: &SecretSealer, password: &str) -> SealedSecret {
        let purpose = SecretPurpose::SmtpPassword;
        sealer
            .seal(purpose.owner(ROW), purpose, password.as_bytes())
            .unwrap()
    }

    fn stored(host: &str, secret: &SealedSecret, loaded: Vec<SealedSecret>) -> StoredEmailDelivery {
        StoredEmailDelivery {
            values: [
                ("email.delivery.enabled".to_owned(), json!(true)),
                ("email.delivery.host".to_owned(), json!(host)),
                (
                    "email.delivery.sender_address".to_owned(),
                    json!("identity@example.test"),
                ),
                (
                    SMTP_AUTHENTICATION_KEY.to_owned(),
                    json!({
                        "method": "password",
                        "username": "mailer",
                        "password": { "secret_ref": secret.reference.as_uuid() },
                    }),
                ),
            ]
            .into(),
            owner_oid: Some(ROW),
            secrets: loaded,
        }
    }

    fn password(delivery: &EmailDelivery) -> (String, String) {
        let EmailDelivery::Ready(settings) = delivery else {
            panic!("expected settings to send with");
        };
        match &settings.authentication {
            SmtpAuthentication::Password { password, .. } => {
                (settings.host.clone(), password.clone())
            }
            other => panic!("expected a password, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_new_server_is_never_paired_with_the_credential_it_replaced() {
        let sealer = ephemeral_secret_sealer().unwrap();
        let store = Arc::new(StubStore::default());
        let delivery = CachedEmailDelivery::from_store(store.clone(), Arc::clone(&sealer));
        let first = sealed_password(&sealer, "first-password");
        store.put(Ok(stored(
            "smtp-1.example.test",
            &first,
            vec![first.clone()],
        )));
        assert_eq!(
            password(&delivery.reload().await.unwrap()),
            (
                "smtp-1.example.test".to_owned(),
                "first-password".to_owned()
            )
        );

        // The new server's password is not stored with it: nothing is sent,
        // not even with the previous password.
        let second = sealed_password(&sealer, "second-password");
        store.put(Ok(stored("smtp-2.example.test", &second, vec![first])));
        assert_eq!(
            *delivery.reload().await.unwrap(),
            EmailDelivery::Unavailable
        );

        // A secret sealed for another row does not open either.
        let other = SecretPurpose::SmtpPassword;
        let foreign = sealer
            .seal(other.owner(Uuid::from_u128(8)), other, b"foreign")
            .unwrap();
        store.put(Ok(stored(
            "smtp-2.example.test",
            &foreign,
            vec![foreign.clone()],
        )));
        assert_eq!(
            *delivery.reload().await.unwrap(),
            EmailDelivery::Unavailable
        );

        store.put(Ok(stored(
            "smtp-2.example.test",
            &second,
            vec![second.clone()],
        )));
        assert_eq!(
            password(&delivery.reload().await.unwrap()),
            (
                "smtp-2.example.test".to_owned(),
                "second-password".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn unchanged_references_keep_the_opened_settings_without_opening_again() {
        let sealer = ephemeral_secret_sealer().unwrap();
        let store = Arc::new(StubStore::default());
        let delivery = CachedEmailDelivery::from_store(store.clone(), Arc::clone(&sealer));
        let secret = sealed_password(&sealer, "password");
        store.put(Ok(stored(
            "smtp.example.test",
            &secret,
            vec![secret.clone()],
        )));
        let opened = delivery.reload().await.unwrap();

        // As after a rewrap: the same reference, other stored bytes. They
        // would not open, and are not opened.
        let mut rewrapped = secret.clone();
        rewrapped.wrapped_dek.reverse();
        store.put(Ok(stored("smtp.example.test", &secret, vec![rewrapped])));
        let kept = delivery.reload().await.unwrap();
        assert!(Arc::ptr_eq(&opened, &kept));
    }

    #[tokio::test]
    async fn a_failed_read_keeps_the_settings_in_force_and_unreadable_ones_stop_delivery() {
        let sealer = ephemeral_secret_sealer().unwrap();
        let store = Arc::new(StubStore::default());
        let delivery = CachedEmailDelivery::from_store(store.clone(), Arc::clone(&sealer));
        let secret = sealed_password(&sealer, "password");
        store.put(Ok(stored(
            "smtp.example.test",
            &secret,
            vec![secret.clone()],
        )));
        let opened = delivery.reload().await.unwrap();

        store.put(Err(()));
        assert!(delivery.reload().await.is_err());
        assert!(Arc::ptr_eq(&opened, &delivery.current()));

        let mut unreadable = stored("smtp.example.test", &secret, vec![secret.clone()]);
        unreadable
            .values
            .insert("email.delivery.port".to_owned(), json!("not a port"));
        store.put(Ok(unreadable));
        assert_eq!(
            *delivery.reload().await.unwrap(),
            EmailDelivery::Unavailable
        );
    }
}
