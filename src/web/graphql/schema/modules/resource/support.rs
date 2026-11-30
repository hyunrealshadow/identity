//! Audit reason validation shared by the business-RBAC roots.

use async_graphql::{Context, Result};
use identity_application::error::codes::rbac;

use crate::graphql::schema::error::app_error;

/// Normalize an optional audit annotation and bound voluntarily supplied text.
/// The service repeats this validation for non-GraphQL callers.
pub(crate) fn normalize_reason(ctx: &Context<'_>, reason: &str) -> Result<String> {
    let reason = reason.trim();
    if reason.chars().count() > 1_000 {
        return Err(app_error(
            ctx,
            rbac::error::InvalidReason::new()
                .min(0)
                .max(1000)
                .with_field("reason"),
        ));
    }
    Ok(reason.to_owned())
}
