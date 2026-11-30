//! Shared query-building, snapshot and LIKE-escaping helpers for repositories.

use chrono::{DateTime, FixedOffset, Utc};
use sea_orm::{
    DatabaseConnection, DatabaseTransaction, DbErr, IsolationLevel, TransactionTrait,
    sea_query::{Expr, extension::postgres::PgExpr},
};

/// Start a consistent snapshot read.
pub(crate) async fn begin_snapshot(db: &DatabaseConnection) -> Result<DatabaseTransaction, DbErr> {
    db.begin_with_config(Some(IsolationLevel::RepeatableRead), None)
        .await
}

#[must_use]
pub(crate) fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Substring `LIKE` pattern matching `term` literally.
#[must_use]
pub(crate) fn contains_pattern(term: &str) -> String {
    format!("%{}%", escape_like(term))
}

/// Case-insensitive literal substring match.
pub(crate) fn contains_text(text: impl Into<Expr>, term: &str) -> Expr {
    text.into().ilike(contains_pattern(term))
}

#[must_use]
pub(crate) fn utc(value: DateTime<FixedOffset>) -> DateTime<Utc> {
    value.with_timezone(&Utc)
}

#[cfg(test)]
mod tests {
    use super::escape_like;

    #[test]
    fn search_terms_treat_sql_wildcards_literally() {
        assert_eq!(escape_like("100%_done"), "100\\%\\_done");
        assert_eq!(escape_like("a\\b"), "a\\\\b");
        assert_eq!(escape_like("ada"), "ada");
    }
}
