//! Queues security notices on their own, once the change they report has
//! committed.

use async_trait::async_trait;
use identity_application::{
    email::OutboundEmail, error::AppError, user::security_notification::SecurityNotificationOutbox,
};
use sea_orm::DatabaseConnection;

use super::EmailQueue;

/// Writes each notice to the outgoing email queue in a statement of its own.
#[derive(Clone)]
pub struct EmailOutbox {
    db: DatabaseConnection,
    queue: EmailQueue,
}

impl EmailOutbox {
    #[must_use]
    pub const fn new(db: DatabaseConnection, queue: EmailQueue) -> Self {
        Self { db, queue }
    }
}

#[async_trait]
impl SecurityNotificationOutbox for EmailOutbox {
    async fn enqueue(&self, email: &OutboundEmail) -> Result<(), AppError> {
        self.queue
            .enqueue(&self.db, email, None)
            .await
            .map_err(AppError::internal)
    }
}
