//! The port the instance sends email through.

use std::sync::Arc;

use async_trait::async_trait;
use identity_domain::secret::{HeldSecret, HoldsSecret, SealedSecret, SecretError, SecretRef};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    email::settings::EmailDeliverySettings,
    error::AppError,
    observability::{BusinessEvent, event_sink},
    secret::SecretSealer,
};

pub use identity_domain::email::EmailMessage;

/// Why a message could not be delivered. `detail` is the mail server's or
/// token endpoint's own explanation, shown only to operators.
#[derive(Debug, Error)]
pub enum EmailDeliveryError {
    #[error("email delivery is not configured")]
    NotConfigured,
    #[error("invalid email address")]
    InvalidAddress,
    #[error("stored email delivery secret could not be read")]
    SecretUnavailable,
    #[error("authentication with the mail server failed: {detail}")]
    Authentication { detail: String },
    /// The mail server refused the message for good (a 5xx reply other
    /// than failed authentication), for example an unknown recipient.
    #[error("the mail server rejected the message: {detail}")]
    Rejected { detail: String },
    #[error("email delivery failed: {detail}")]
    Transport { detail: String },
}

impl EmailDeliveryError {
    /// A bounded, credential-free reason for diagnostics.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::InvalidAddress => "invalid_address",
            Self::SecretUnavailable => "secret_unavailable",
            Self::Authentication { .. } => "authentication_failed",
            Self::Rejected { .. } => "rejected",
            Self::Transport { .. } => "transport_failed",
        }
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Authentication { detail }
            | Self::Rejected { detail }
            | Self::Transport { detail } => Some(detail),
            _ => None,
        }
    }
}

#[async_trait]
pub trait EmailSender: Send + Sync {
    /// Deliver `message` with `settings`. Callers pass the settings so an
    /// operator's test uses exactly what was just saved.
    async fn send(
        &self,
        settings: &EmailDeliverySettings<String>,
        message: EmailMessage,
    ) -> Result<(), EmailDeliveryError>;
}

/// The email delivery settings in force, with their secrets opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailDelivery {
    /// The settings to send with.
    Ready(Box<EmailDeliverySettings<String>>),
    /// Stored settings with a secret that cannot be opened. Nothing is sent
    /// with them, and never with the secrets they replaced, until they are
    /// saved again or the key that opens them is configured.
    Unavailable,
}

/// Where the delivery settings in force come from.
#[async_trait]
pub trait EmailDeliverySource: Send + Sync {
    /// The settings last loaded.
    fn current(&self) -> Arc<EmailDelivery>;

    /// Loads the stored settings again and puts them in force.
    async fn reload(&self) -> Result<Arc<EmailDelivery>, AppError>;
}

/// Opens the secrets of `stored`, the delivery settings as stored with the
/// secrets their row references, owned by `owner_oid`, the oid of that row.
/// A secret that cannot be opened makes the settings unavailable; it is
/// reported without anything that identifies the secret.
#[must_use]
pub fn open_email_delivery(
    sealer: &SecretSealer,
    owner_oid: Option<Uuid>,
    stored: EmailDeliverySettings<HeldSecret>,
) -> EmailDelivery {
    let opened = match owner_oid {
        Some(owner_oid) => sealer.open_record(owner_oid, stored),
        // Without a stored row there is nothing to reference a secret.
        None => stored.try_map_secrets(|_, _| Err(SecretError::NotFound)),
    };
    match opened {
        Ok(settings) => EmailDelivery::Ready(Box::new(settings)),
        Err(error) => {
            tracing::warn!(error = %error, "email delivery secret could not be opened");
            event_sink().emit(
                BusinessEvent::business("email.delivery.open")
                    .outcome("failure")
                    .reason(error.reason()),
            );
            EmailDelivery::Unavailable
        }
    }
}

/// `stored`, the delivery settings as stored, holding each referenced secret
/// found among `loaded`.
#[must_use]
pub fn hold_email_delivery_secrets(
    stored: EmailDeliverySettings,
    loaded: &[SealedSecret],
) -> EmailDeliverySettings<HeldSecret> {
    let held = stored.try_map_secrets(|_, reference| {
        let reference = SecretRef::from(reference);
        let sealed = loaded
            .iter()
            .find(|sealed| sealed.reference == reference)
            .cloned();
        Ok::<_, std::convert::Infallible>(HeldSecret::new(reference, sealed))
    });
    match held {
        Ok(held) => held,
        Err(never) => match never {},
    }
}
