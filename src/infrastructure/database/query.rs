use sea_orm::sea_query::{
    Expr, ExprTrait, Func, IntoColumnRef, Query, SelectStatement, extension::postgres::PgExpr,
};

pub fn json_text(column: impl IntoColumnRef, field: &str) -> Expr {
    Expr::col(column).cast_json_field(field)
}

pub fn jsonb_set(column: impl IntoColumnRef, field: &str, value: impl Into<Expr>) -> Expr {
    Func::cust("jsonb_set")
        .args([
            Expr::col(column),
            Expr::value(vec![field.to_owned()]).cast_as("text[]"),
            value.into(),
            Expr::value(true),
        ])
        .into()
}

/// Text at a nested path of a `jsonb` column; null when any step is missing.
pub fn json_path_text(column: impl IntoColumnRef, parents: &[&str], field: &str) -> Expr {
    json_path(column, parents).cast_json_field(field)
}

/// The `jsonb` value of one field.
pub fn json_field(column: impl IntoColumnRef, field: &str) -> Expr {
    json_path(column, &[field])
}

/// Whether the `jsonb` string array (or object) at `path` contains `key`.
pub fn jsonb_exists(column: impl IntoColumnRef, path: &[&str], key: impl Into<Expr>) -> Expr {
    Func::cust("jsonb_exists")
        .args([json_path(column, path), key.into()])
        .into()
}

fn json_path(column: impl IntoColumnRef, path: &[&str]) -> Expr {
    path.iter().fold(Expr::col(column), |value, field| {
        value.get_json_field(*field)
    })
}

/// Shared form of [`advisory_transaction_lock`].
pub fn advisory_transaction_lock_shared(key: impl Into<Expr>) -> SelectStatement {
    Query::select()
        .expr(Func::cust("pg_advisory_xact_lock_shared").arg(key))
        .to_owned()
}

pub fn advisory_transaction_lock(key: impl Into<Expr>) -> SelectStatement {
    Query::select()
        .expr(Func::cust("pg_advisory_xact_lock").arg(key))
        .to_owned()
}
