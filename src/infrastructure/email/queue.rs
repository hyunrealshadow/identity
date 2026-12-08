//! The outgoing email queue. A message is written to the job queue in the
//! same transaction as the change that causes it, so a stored verification,
//! invitation or sign-in code always has its email on the way, and a
//! refused change queues nothing. The queued job holds the message only in
//! data-protected form: its body carries codes and links.

use crate::database::timestamp::ToDb;
use std::sync::Arc;

use identity_application::data_protection::DataProtector;
use identity_domain::email::{EmailMessage, OutboundEmail};
use jiff::Timestamp;
use sea_orm::{
    ConnectionTrait, DbErr,
    sea_query::{Expr, Query},
};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use uuid::Uuid;

use crate::jobs::tables::{Apalis, Jobs};

/// The job queue that delivers outgoing email.
pub const EMAIL_QUEUE: &str = "identity.email";

/// Data-protection purpose of a queued message.
const QUEUED_EMAIL_PURPOSE: &str = "email.queue.message";

#[derive(Clone, Serialize, Deserialize)]
struct EmailMessageDto {
    to_address: String,
    to_name: Option<String>,
    subject: String,
    html: String,
}

impl From<&EmailMessage> for EmailMessageDto {
    fn from(message: &EmailMessage) -> Self {
        Self {
            to_address: message.to_address.clone(),
            to_name: message.to_name.clone(),
            subject: message.subject.clone(),
            html: message.html.clone(),
        }
    }
}

impl From<EmailMessageDto> for EmailMessage {
    fn from(dto: EmailMessageDto) -> Self {
        Self {
            to_address: dto.to_address,
            to_name: dto.to_name,
            subject: dto.subject,
            html: dto.html,
        }
    }
}

/// One queued message. Only `kind` and `expires_at` are readable without
/// the data-protection key.
#[derive(Clone, Serialize, Deserialize)]
pub struct EmailJob {
    pub kind: String,
    pub expires_at: Timestamp,
    pub message: String,
    /// The account challenge whose link the message carries; its delivery
    /// outcome is recorded there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_to: Option<Uuid>,
    /// Prior failed delivery attempts already tried by a worker.
    #[serde(default)]
    pub prior_attempts: u32,
}

impl std::fmt::Debug for EmailJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailJob")
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Writes messages to the queue and reads them back for delivery.
#[derive(Clone)]
pub struct EmailQueue {
    protector: Arc<dyn DataProtector>,
    queue: String,
}

fn failed(error: impl std::fmt::Display) -> DbErr {
    DbErr::Custom(format!("email could not be queued: {error}"))
}

impl EmailQueue {
    #[must_use]
    pub fn new(protector: Arc<dyn DataProtector>) -> Self {
        Self {
            protector,
            queue: EMAIL_QUEUE.to_owned(),
        }
    }

    /// Write to another queue than the one the email workers read, so a
    /// test's messages stay apart from a running instance's.
    #[must_use]
    pub fn with_queue(mut self, queue: impl Into<String>) -> Self {
        self.queue = queue.into();
        self
    }

    /// Queue `email` inside the caller's transaction; it is delivered only
    /// if the transaction commits. The outcome is recorded on the account
    /// challenge `report_to` when given.
    pub async fn enqueue(
        &self,
        connection: &impl ConnectionTrait,
        email: &OutboundEmail,
        report_to: Option<Uuid>,
    ) -> Result<(), DbErr> {
        let plain = serde_json::to_vec(&EmailMessageDto::from(&email.message)).map_err(failed)?;
        let message = self
            .protector
            .protect(QUEUED_EMAIL_PURPOSE, &plain)
            .await
            .map_err(failed)?;
        let job = serde_json::to_vec(&EmailJob {
            kind: email.kind.to_owned(),
            expires_at: email.expires_at,
            message,
            report_to,
            prior_attempts: 0,
        })
        .map_err(failed)?;
        self.insert(connection, job, Expr::current_timestamp())
            .await
    }

    /// Schedule another delivery attempt of an already-queued `job` at `run_at`
    /// without blocking the worker in memory.
    pub async fn requeue_after(
        &self,
        connection: &impl ConnectionTrait,
        job: &EmailJob,
        run_at: Timestamp,
    ) -> Result<(), DbErr> {
        let encoded = serde_json::to_vec(job).map_err(failed)?;
        self.insert(connection, encoded, Expr::value(run_at.to_db()))
            .await
    }

    /// The columns apalis-postgres writes for a new task; the queue's own
    /// trigger wakes the workers when the transaction commits.
    async fn insert(
        &self,
        connection: &impl ConnectionTrait,
        job: Vec<u8>,
        run_at: Expr,
    ) -> Result<(), DbErr> {
        let statement = Query::insert()
            .into_table((Apalis::Schema, Jobs::Table))
            .columns([
                Jobs::Id,
                Jobs::JobType,
                Jobs::Job,
                Jobs::Status,
                Jobs::Attempts,
                Jobs::MaxAttempts,
                Jobs::RunAt,
                Jobs::Priority,
            ])
            .values([
                Expr::value(Ulid::generate().to_string()),
                Expr::value(self.queue.clone()),
                Expr::value(job),
                Expr::value("Pending"),
                Expr::value(0i32),
                Expr::value(1i32),
                run_at,
                Expr::value(0i32),
            ])
            .map_err(failed)?
            .to_owned();
        connection.execute(&statement).await?;
        Ok(())
    }

    /// The message of a queued job, or a bounded reason why it cannot be
    /// read.
    pub async fn open(&self, job: &EmailJob) -> Result<EmailMessage, &'static str> {
        let plain = self
            .protector
            .unprotect(QUEUED_EMAIL_PURPOSE, &job.message)
            .await
            .map_err(|_| "message_unreadable")?;
        serde_json::from_slice::<EmailMessageDto>(&plain)
            .map(EmailMessage::from)
            .map_err(|_| "message_unreadable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_message_dto_preserves_json_wire_format() {
        let message = EmailMessage {
            to_address: "alice@example.test".to_owned(),
            to_name: Some("Alice".to_owned()),
            subject: "Verify".to_owned(),
            html: "<p>Hello</p>".to_owned(),
        };
        let bytes = serde_json::to_vec(&EmailMessageDto::from(&message)).unwrap();
        let decoded: EmailMessage = serde_json::from_slice::<EmailMessageDto>(&bytes)
            .unwrap()
            .into();
        assert_eq!(decoded, message);
    }
}
