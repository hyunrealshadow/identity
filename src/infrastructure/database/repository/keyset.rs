//! Keyset pagination for SeaORM selects, shared by every paginated repository.

use crate::database::timestamp::ToDb;
use identity_domain::{
    audit::AuditEventSortKey,
    authentication::repository::SessionSortKey,
    pagination::{
        CursorComparison, Page, PageItem, PageWindow, SortKey, Tie, TimestampOidKey,
        finalize_keyset_page,
    },
};
use sea_orm::{
    Condition, DbErr, Order, QuerySelect, Value,
    sea_query::{ColumnRef, Expr, ExprTrait, IntoColumnRef, SelectStatement},
};

use super::shared::page_fetch_limit_u64;

/// Database values of one keyset position: the sort column and its unique
/// tie-breaker, in that order.
pub(crate) trait KeysetPosition {
    fn values(&self) -> (Value, Value);
}

impl KeysetPosition for SortKey {
    fn values(&self) -> (Value, Value) {
        match self {
            Self::Timestamp { at, tie } => (at.to_db().into(), tie_value(*tie)),
            Self::Text { value, tie } => (value.clone().into(), tie_value(*tie)),
        }
    }
}

impl KeysetPosition for SessionSortKey {
    fn values(&self) -> (Value, Value) {
        (self.last_active_at.to_db().into(), self.id.into())
    }
}

impl KeysetPosition for TimestampOidKey {
    fn values(&self) -> (Value, Value) {
        (self.at.to_db().into(), self.oid.into())
    }
}

impl KeysetPosition for AuditEventSortKey {
    fn values(&self) -> (Value, Value) {
        (self.occurred_at.to_db().into(), self.id.into())
    }
}

fn tie_value(tie: Tie) -> Value {
    match tie {
        Tie::Id(id) => id.into(),
        Tie::Oid(oid) => oid.into(),
    }
}

/// Stable `(sort column, unique tie-breaker)` order of one connection.
#[derive(Clone)]
pub(crate) struct KeysetOrder {
    column: ColumnRef,
    tie: ColumnRef,
    descending: bool,
}

impl KeysetOrder {
    pub(crate) fn new(
        column: impl IntoColumnRef,
        tie: impl IntoColumnRef,
        descending: bool,
    ) -> Self {
        Self {
            column: column.into_column_ref(),
            tie: tie.into_column_ref(),
            descending,
        }
    }

    fn beyond<K: KeysetPosition>(&self, key: &K, comparison: CursorComparison) -> Condition {
        let (value, tie_value) = key.values();
        let column = || Expr::col(self.column.clone());
        let tie = Expr::col(self.tie.clone());
        let (beyond, tie_beyond) = if comparison.seeks_greater(!self.descending) {
            (column().gt(value.clone()), tie.gt(tie_value))
        } else {
            (column().lt(value.clone()), tie.lt(tie_value))
        };
        Condition::any()
            .add(beyond)
            .add(Condition::all().add(column().eq(value)).add(tie_beyond))
    }

    pub(crate) fn apply<K: KeysetPosition>(
        &self,
        select: &mut SelectStatement,
        window: &PageWindow<K>,
    ) -> Result<(), DbErr> {
        if let Some(key) = &window.after {
            select.cond_where(self.beyond(key, CursorComparison::After));
        }
        if let Some(key) = &window.before {
            select.cond_where(self.beyond(key, CursorComparison::Before));
        }
        let order = if window.order_is_descending(self.descending) {
            Order::Desc
        } else {
            Order::Asc
        };
        select
            .order_by(self.column.clone(), order.clone())
            .order_by(self.tie.clone(), order)
            .limit(page_fetch_limit_u64(window.limit)?);
        Ok(())
    }
}

/// Restrict a select to one keyset window, over-fetching one row to detect
/// whether more rows follow. Build the page with [`KeysetRows::from_fetched`].
pub(crate) trait KeysetSelect: Sized {
    fn keyset<K: KeysetPosition>(
        self,
        order: &KeysetOrder,
        window: &PageWindow<K>,
    ) -> Result<Self, DbErr>;
}

impl<S: QuerySelect<QueryStatement = SelectStatement>> KeysetSelect for S {
    fn keyset<K: KeysetPosition>(
        mut self,
        order: &KeysetOrder,
        window: &PageWindow<K>,
    ) -> Result<Self, DbErr> {
        order.apply(QuerySelect::query(&mut self), window)?;
        Ok(self)
    }
}

/// Rows of one page in connection order, with the over-fetched row removed.
pub(crate) struct KeysetRows<R> {
    rows: Vec<R>,
    has_previous_page: bool,
    has_next_page: bool,
}

impl<R> KeysetRows<R> {
    /// Build a page from a `limit + 1` fetch made in traversal order.
    pub(crate) fn from_fetched<K>(window: &PageWindow<K>, fetched: Vec<R>) -> Self {
        let (rows, has_previous_page, has_next_page) = finalize_keyset_page(
            window.direction,
            fetched,
            window.limit,
            window.after.is_some(),
            window.before.is_some(),
        );
        Self {
            rows,
            has_previous_page,
            has_next_page,
        }
    }

    pub(crate) fn into_page<T, K, E>(
        self,
        map: impl FnMut(R) -> Result<PageItem<T, K>, E>,
    ) -> Result<Page<T, K>, E> {
        Ok(Page {
            items: self.rows.into_iter().map(map).collect::<Result<_, _>>()?,
            has_previous_page: self.has_previous_page,
            has_next_page: self.has_next_page,
        })
    }

    /// Take the rows out to map them together, for example to load their
    /// related rows in one query; [`KeysetBounds::into_page`] completes the page.
    pub(crate) fn take(self) -> (Vec<R>, KeysetBounds) {
        (
            self.rows,
            KeysetBounds {
                has_previous_page: self.has_previous_page,
                has_next_page: self.has_next_page,
            },
        )
    }
}

/// Boundary flags of a page whose rows are being mapped together.
pub(crate) struct KeysetBounds {
    has_previous_page: bool,
    has_next_page: bool,
}

impl KeysetBounds {
    pub(crate) fn into_page<T, K>(self, items: Vec<PageItem<T, K>>) -> Page<T, K> {
        Page {
            items,
            has_previous_page: self.has_previous_page,
            has_next_page: self.has_next_page,
        }
    }
}
