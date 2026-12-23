//! Email delivery over SMTP, the outgoing email queue, and rendering of
//! email templates.

mod delivery;
mod outbox;
pub mod queue;
mod smtp;
mod template;

pub use delivery::CachedEmailDelivery;
pub use outbox::EmailOutbox;
pub use queue::{EMAIL_QUEUE, EmailJob, EmailQueue};
pub use smtp::SmtpEmailSender;
pub use template::TeraEmailTemplateRenderer;
