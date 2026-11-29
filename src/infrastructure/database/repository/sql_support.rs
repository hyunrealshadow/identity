//! Shared SQL bind, keyset pagination, and LIKE-escaping helpers for repositories.

use chrono::{DateTime, FixedOffset, Utc};
use identity_domain::pagination::{
    CursorComparison, Page, PageDirection, PageItem, PageWindow, SortKey, Tie,
};
use sea_orm::{DbErr, Value};

#[derive(Default)]
pub(crate) struct Binds {
    values: Vec<Value>,
}

impl Binds {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push<T: Into<Value>>(&mut self, value: T) -> String {
        self.values.push(value.into());
        format!("${}", self.values.len())
    }

    pub(crate) fn into_values(self) -> Vec<Value> {
        self.values
    }
}

#[must_use]
pub(crate) fn page_flags(
    direction: PageDirection,
    has_more: bool,
    after_present: bool,
    before_present: bool,
) -> (bool, bool) {
    direction.page_flags(has_more, after_present, before_present)
}

/// Build the stable `(sort column, unique tie-breaker)` keyset predicate.
///
/// `column` and `tie_expr` are compile-time SQL fragments chosen from a closed
/// whitelist; values are always bound.
pub(crate) fn keyset_condition(
    column: &str,
    tie_expr: &str,
    key: &SortKey,
    comparison: CursorComparison,
    ascending: bool,
    binds: &mut Binds,
) -> String {
    let (value_placeholder, equal_placeholder, tie_placeholder) = match key {
        SortKey::Timestamp { at, tie } => {
            let value = at.fixed_offset();
            let first = binds.push(value);
            let second = binds.push(value);
            let tie = push_tie(binds, tie);
            (first, second, tie)
        }
        SortKey::Text { value, tie } => {
            let first = binds.push(value.clone());
            let second = binds.push(value.clone());
            let tie = push_tie(binds, tie);
            (first, second, tie)
        }
    };
    let after = matches!(comparison, CursorComparison::After);
    let (operator, tie_operator) = if after == ascending {
        (">", ">")
    } else {
        ("<", "<")
    };
    format!(
        "({column} {operator} {value_placeholder} OR ({column} = {equal_placeholder} AND {tie_expr} {tie_operator} {tie_placeholder}))"
    )
}

/// Push keyset boundary conditions + fetch `LIMIT` bind onto `conditions` and `binds`,
/// returning `(direction_sql, limit_placeholder)`.
pub(crate) fn push_keyset_window(
    column: &str,
    tie_expr: &str,
    window: &PageWindow<SortKey>,
    order_descending: bool,
    conditions: &mut Vec<String>,
    binds: &mut Binds,
) -> Result<(&'static str, String), DbErr> {
    let ascending = !order_descending;
    for (key, comparison) in [
        (&window.after, CursorComparison::After),
        (&window.before, CursorComparison::Before),
    ] {
        if let Some(key) = key {
            conditions.push(keyset_condition(
                column, tie_expr, key, comparison, ascending, binds,
            ));
        }
    }
    let direction_sql = if window.order_is_descending(order_descending) {
        "DESC"
    } else {
        "ASC"
    };
    let limit_placeholder = binds.push(super::shared::page_fetch_limit_i64(window.limit)?);
    Ok((direction_sql, limit_placeholder))
}

/// Truncate an over-fetched (`limit + 1`) row set, reverse on backward paging,
/// map rows into [`PageItem`], and compute accurate Relay edge flags.
pub(crate) fn finalize_rows<R, T, E>(
    window: &PageWindow<SortKey>,
    mut rows: Vec<R>,
    mut map: impl FnMut(R) -> Result<PageItem<T, SortKey>, E>,
) -> Result<Page<T, SortKey>, E> {
    let has_more = rows.len() > window.limit;
    rows.truncate(window.limit);
    if window.direction == PageDirection::Backward {
        rows.reverse();
    }
    let items = rows
        .into_iter()
        .map(&mut map)
        .collect::<Result<Vec<_>, _>>()?;
    let (has_previous_page, has_next_page) = page_flags(
        window.direction,
        has_more,
        window.after.is_some(),
        window.before.is_some(),
    );
    Ok(Page {
        items,
        has_previous_page,
        has_next_page,
    })
}

fn push_tie(binds: &mut Binds, tie: &Tie) -> String {
    match tie {
        Tie::Id(id) => binds.push(*id),
        Tie::Oid(oid) => binds.push(*oid),
    }
}

#[must_use]
pub(crate) fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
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
