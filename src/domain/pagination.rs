//! Shared Relay-style keyset pagination primitives, strong sort keys, and
//! central registry of typed cursor kinds.

use std::{
    fmt::{self, Debug, Formatter},
    marker::PhantomData,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::auth::repository::SessionSortKey;

/// Default Relay connection page size when neither `first` nor `last` is supplied.
pub const DEFAULT_PAGE_SIZE: usize = 20;

/// Maximum Relay connection page size accepted across GraphQL and application queries.
pub const MAX_PAGE_SIZE: usize = 100;

/// Unique tie-breaker persisted alongside a primary keyset column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tie {
    Id(i64),
    Oid(Uuid),
}

/// Unified keyset sort key for standard timestamp/text ordered Relay queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SortKey {
    Timestamp {
        #[serde(with = "chrono::serde::ts_microseconds")]
        at: DateTime<Utc>,
        tie: Tie,
    },
    Text {
        value: String,
        tie: Tie,
    },
}

impl SortKey {
    #[must_use]
    pub const fn created_at_id(at: DateTime<Utc>, id: i64) -> Self {
        Self::Timestamp {
            at,
            tie: Tie::Id(id),
        }
    }

    #[must_use]
    pub fn created_at_oid(at: DateTime<Utc>, oid: impl Into<Uuid>) -> Self {
        Self::Timestamp {
            at,
            tie: Tie::Oid(oid.into()),
        }
    }

    #[must_use]
    pub fn text_id(value: impl Into<String>, id: i64) -> Self {
        Self::Text {
            value: value.into(),
            tie: Tie::Id(id),
        }
    }

    #[must_use]
    pub fn text_oid(value: impl Into<String>, oid: impl Into<Uuid>) -> Self {
        Self::Text {
            value: value.into(),
            tie: Tie::Oid(oid.into()),
        }
    }
}

/// Keyset position combining a UTC microsecond timestamp and a UUID tie-breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimestampOidKey {
    #[serde(with = "chrono::serde::ts_microseconds")]
    pub at: DateTime<Utc>,
    pub oid: Uuid,
}

/// Keyset position plus snapshot anchor for stable time-windowed audit queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCursorKey {
    #[serde(with = "chrono::serde::ts_microseconds")]
    pub occurred_at: DateTime<Utc>,
    pub id: i64,
    #[serde(with = "chrono::serde::ts_microseconds")]
    pub snapshot_at: DateTime<Utc>,
}

/// Registry contract for every paginated collection that issues opaque Relay cursors.
///
/// Each kind carries an AEAD domain-separation `PURPOSE` string (`"cursor:<slug>"`)
/// and a strongly-typed serializable `Key`, so cursors minted for one collection
/// cannot decode as another even at runtime.
pub trait CursorKind: 'static {
    const NAME: &'static str;
    const PURPOSE: &'static str;
    type Key: Serialize + DeserializeOwned + Send + Sync;

    fn validate_key(_key: &Self::Key) -> bool {
        true
    }
}

/// Central registry of all paginated cursor kinds across the service.
pub mod cursor_kind {
    use super::*;

    macro_rules! cursor_kinds {
        (
            $(
                $name:ident => ($slug:literal, $key:ty $(, validate: $validate:expr)?)
            ),* $(,)?
        ) => {
            #[cfg(test)]
            pub const ALL_PURPOSES: &[(&str, &str)] = &[
                $((stringify!($name), concat!("cursor:", $slug))),*
            ];

            $(
                #[derive(Debug, Clone, Copy, PartialEq, Eq)]
                pub struct $name;

                impl CursorKind for $name {
                    const NAME: &'static str = stringify!($name);
                    const PURPOSE: &'static str = concat!("cursor:", $slug);
                    type Key = $key;
                    $(
                        fn validate_key(key: &Self::Key) -> bool {
                            let predicate: fn(&Self::Key) -> bool = $validate;
                            predicate(key)
                        }
                    )?
                }
            )*
        };
    }

    cursor_kinds! {
        Resource => ("resource", SortKey),
        Scope => ("scope", SortKey),
        Role => ("role", SortKey),
        UserRole => ("user_role", SortKey),
        UserRoleGrant => ("user_role_grant", SortKey),
        EffectivePermission => ("effective_permission", SortKey),
        ClientScope => ("client_scope", SortKey),
        Client => ("client", SortKey),
        Group => ("group", SortKey),
        GroupMembership => ("group_membership", SortKey),
        GroupRole => ("group_role", SortKey),
        AccountGroup => ("account_group", SortKey),
        AccountRole => ("account_role", SortKey),
        AccountPermission => ("account_permission", SortKey),
        User => ("user", SortKey),
        Key => ("key", TimestampOidKey),
        Session => ("session", SessionSortKey, validate: |key: &SessionSortKey| key.id > 0),
        AuditEvent => ("audit", AuditCursorKey),
    }
}

/// Which cursor boundary is being applied in SQL keyset comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorComparison {
    After,
    Before,
}

impl CursorComparison {
    /// Whether rows beyond the cursor compare greater in the column's order.
    #[must_use]
    pub const fn seeks_greater(self, ascending: bool) -> bool {
        matches!(self, Self::After) == ascending
    }
}

/// Opaque protected cursor token tagged with its [`CursorKind`].
pub struct Cursor<K> {
    token: String,
    marker: PhantomData<fn() -> K>,
}

impl<K> Clone for Cursor<K> {
    fn clone(&self) -> Self {
        Self {
            token: self.token.clone(),
            marker: PhantomData,
        }
    }
}

impl<K> PartialEq for Cursor<K> {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
    }
}

impl<K> Eq for Cursor<K> {}

impl<K: CursorKind> Debug for Cursor<K> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Cursor")
            .field(&K::NAME)
            .field(&"[redacted]")
            .finish()
    }
}

impl<K> Cursor<K> {
    #[must_use]
    pub fn from_token(token: String) -> Self {
        Self {
            token,
            marker: PhantomData,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.token
    }

    #[must_use]
    pub fn into_token(self) -> String {
        self.token
    }
}

impl<K> AsRef<str> for Cursor<K> {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl<K> From<Cursor<K>> for String {
    fn from(cursor: Cursor<K>) -> Self {
        cursor.token
    }
}

/// Unvalidated Relay pagination input carried from transport adapters to services.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageInput {
    pub first: Option<u32>,
    pub after: Option<String>,
    pub last: Option<u32>,
    pub before: Option<String>,
}

impl PageInput {
    #[must_use]
    pub fn as_raw(&self) -> RawPageArgs<'_> {
        RawPageArgs::from_u32(
            self.first,
            self.after.as_deref(),
            self.last,
            self.before.as_deref(),
        )
    }
}

/// Decoded keyset window passed from an application service to a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageWindow<K = SortKey> {
    pub direction: PageDirection,
    pub after: Option<K>,
    pub before: Option<K>,
    pub limit: usize,
}

impl<K> PageWindow<K> {
    #[must_use]
    pub fn map_keys<U>(self, mut f: impl FnMut(K) -> U) -> PageWindow<U> {
        PageWindow {
            direction: self.direction,
            after: self.after.map(&mut f),
            before: self.before.map(f),
            limit: self.limit,
        }
    }

    #[must_use]
    pub const fn order_is_descending(&self, default_descending: bool) -> bool {
        self.direction.order_is_descending(default_descending)
    }
}

/// One page item paired with its keyset position or protected Relay cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageItem<T, C = SortKey> {
    pub item: T,
    pub cursor: C,
}

/// Relay-style keyset page carrying items and bidirectional boundary flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T, C = SortKey> {
    pub items: Vec<PageItem<T, C>>,
    pub has_previous_page: bool,
    pub has_next_page: bool,
}

impl<T, C> Page<T, C> {
    /// Empty page with both boundary flags cleared.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            items: Vec::new(),
            has_previous_page: false,
            has_next_page: false,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Truncate an over-fetched (`limit + 1`) vector, reverse on backward paging,
    /// and compute accurate Relay edge flags.
    #[must_use]
    pub fn from_fetched(
        direction: PageDirection,
        fetched: Vec<PageItem<T, C>>,
        limit: usize,
        after_present: bool,
        before_present: bool,
    ) -> Self {
        let (items, has_previous_page, has_next_page) =
            finalize_keyset_page(direction, fetched, limit, after_present, before_present);
        Self {
            items,
            has_previous_page,
            has_next_page,
        }
    }

    /// Map each item value while preserving its cursor.
    #[must_use]
    pub fn map_items<U>(self, mut f: impl FnMut(T) -> U) -> Page<U, C> {
        Page {
            items: self
                .items
                .into_iter()
                .map(|entry| PageItem {
                    item: f(entry.item),
                    cursor: entry.cursor,
                })
                .collect(),
            has_previous_page: self.has_previous_page,
            has_next_page: self.has_next_page,
        }
    }

    /// Map each cursor value while preserving its item.
    #[must_use]
    pub fn map_cursors<C2>(self, mut f: impl FnMut(C) -> C2) -> Page<T, C2> {
        Page {
            items: self
                .items
                .into_iter()
                .map(|entry| PageItem {
                    item: entry.item,
                    cursor: f(entry.cursor),
                })
                .collect(),
            has_previous_page: self.has_previous_page,
            has_next_page: self.has_next_page,
        }
    }
}

/// Repository page paired with a snapshot parent version for CAS checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedPage<P, V = Uuid> {
    pub page: P,
    pub user_version: V,
}

/// Traversal direction for a Relay keyset query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageDirection {
    Forward,
    Backward,
}

impl PageDirection {
    /// Effective SQL sort direction for a query given the natural order direction
    /// (`default_descending`) and the traversal direction.
    #[must_use]
    pub const fn order_is_descending(self, default_descending: bool) -> bool {
        match self {
            Self::Forward => default_descending,
            Self::Backward => !default_descending,
        }
    }

    /// Compute `(has_previous_page, has_next_page)` from keyset over-fetch (`has_more`)
    /// and supplied boundary cursors.
    #[must_use]
    pub const fn page_flags(
        self,
        has_more: bool,
        after_present: bool,
        before_present: bool,
    ) -> (bool, bool) {
        match self {
            Self::Forward => (after_present, has_more),
            Self::Backward => (has_more, before_present),
        }
    }
}

/// Unvalidated Relay connection arguments before boundary checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawPageArgs<'a> {
    pub first: Option<i64>,
    pub after: Option<&'a str>,
    pub last: Option<i64>,
    pub before: Option<&'a str>,
}

impl<'a> RawPageArgs<'a> {
    #[must_use]
    pub fn from_i32(
        first: Option<i32>,
        after: Option<&'a str>,
        last: Option<i32>,
        before: Option<&'a str>,
    ) -> Self {
        Self {
            first: first.map(i64::from),
            after,
            last: last.map(i64::from),
            before,
        }
    }

    #[must_use]
    pub fn from_u32(
        first: Option<u32>,
        after: Option<&'a str>,
        last: Option<u32>,
        before: Option<&'a str>,
    ) -> Self {
        Self {
            first: first.map(i64::from),
            after,
            last: last.map(i64::from),
            before,
        }
    }
}

/// Validated Relay pagination parameters ready for cursor decoding and query execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPage<'a> {
    pub direction: PageDirection,
    pub limit: usize,
    pub after: Option<&'a str>,
    pub before: Option<&'a str>,
}

/// Domain validation failure for Relay pagination arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaginationError {
    /// Caller combined incompatible forward and backward pagination arguments.
    ConflictingArguments { both_sizes: bool },
    /// Caller supplied a page size outside `1..=max`.
    InvalidPageSize { field: &'static str, max: usize },
}

/// Validate Relay connection arguments consistently across adapters and services.
///
/// Rejects all incompatible argument pairs (`first`+`last`, `after`+`before`,
/// `first`+`before`, `last`+`after`) and bounds the active page size to `1..=max_size`.
pub fn validate_page_arguments(
    args: RawPageArgs<'_>,
    default_size: usize,
    max_size: usize,
) -> Result<ValidatedPage<'_>, PaginationError> {
    let both_sizes = args.first.is_some() && args.last.is_some();
    let conflict = both_sizes
        || (args.after.is_some() && args.before.is_some())
        || (args.first.is_some() && args.before.is_some())
        || (args.last.is_some() && args.after.is_some());
    if conflict {
        return Err(PaginationError::ConflictingArguments { both_sizes });
    }

    let backward = args.last.is_some() || (args.first.is_none() && args.before.is_some());
    let (direction, raw_size, field, after, before) = if backward {
        (
            PageDirection::Backward,
            args.last,
            "last",
            None,
            args.before,
        )
    } else {
        (
            PageDirection::Forward,
            args.first,
            "first",
            args.after,
            None,
        )
    };

    let max_i64 = i64::try_from(max_size).unwrap_or(i64::MAX);
    let limit = match raw_size {
        None => default_size.clamp(1, max_size),
        Some(value) if value < 1 || value > max_i64 => {
            return Err(PaginationError::InvalidPageSize {
                field,
                max: max_size,
            });
        }
        Some(value) => value as usize,
    };

    Ok(ValidatedPage {
        direction,
        limit,
        after,
        before,
    })
}

/// Truncate a `limit + 1` keyset fetch, restore connection order for backward
/// traversal, and compute `(has_previous_page, has_next_page)`.
#[must_use]
pub fn finalize_keyset_page<T>(
    direction: PageDirection,
    mut items: Vec<T>,
    limit: usize,
    after_present: bool,
    before_present: bool,
) -> (Vec<T>, bool, bool) {
    let has_more = items.len() > limit;
    items.truncate(limit);
    if direction == PageDirection::Backward {
        items.reverse();
    }
    let (has_previous_page, has_next_page) =
        direction.page_flags(has_more, after_present, before_present);
    (items, has_previous_page, has_next_page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_every_incompatible_relay_argument_pair() {
        let cases = [
            RawPageArgs::from_i32(Some(10), None, Some(10), None),
            RawPageArgs::from_i32(None, Some("a"), None, Some("b")),
            RawPageArgs::from_i32(Some(10), None, None, Some("b")),
            RawPageArgs::from_i32(None, Some("a"), Some(10), None),
        ];
        for (index, args) in cases.into_iter().enumerate() {
            let err = validate_page_arguments(args, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE).unwrap_err();
            assert_eq!(
                err,
                PaginationError::ConflictingArguments {
                    both_sizes: index == 0,
                }
            );
        }
    }

    #[test]
    fn enforces_page_size_bounds_without_wraparound() {
        for bad in [-5_i64, 0, 101, i64::MIN, i64::MAX] {
            let forward_err = validate_page_arguments(
                RawPageArgs {
                    first: Some(bad),
                    ..Default::default()
                },
                DEFAULT_PAGE_SIZE,
                MAX_PAGE_SIZE,
            )
            .unwrap_err();
            assert_eq!(
                forward_err,
                PaginationError::InvalidPageSize {
                    field: "first",
                    max: MAX_PAGE_SIZE,
                }
            );

            let backward_err = validate_page_arguments(
                RawPageArgs {
                    last: Some(bad),
                    ..Default::default()
                },
                DEFAULT_PAGE_SIZE,
                MAX_PAGE_SIZE,
            )
            .unwrap_err();
            assert_eq!(
                backward_err,
                PaginationError::InvalidPageSize {
                    field: "last",
                    max: MAX_PAGE_SIZE,
                }
            );
        }

        let min_ok = validate_page_arguments(
            RawPageArgs::from_i32(Some(1), None, None, None),
            DEFAULT_PAGE_SIZE,
            MAX_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(min_ok.limit, 1);

        let max_ok = validate_page_arguments(
            RawPageArgs::from_i32(None, None, Some(100), Some("cur")),
            DEFAULT_PAGE_SIZE,
            MAX_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(max_ok.direction, PageDirection::Backward);
        assert_eq!(max_ok.limit, 100);
        assert_eq!(max_ok.before, Some("cur"));
    }

    #[test]
    fn resolves_default_direction_and_limit() {
        let default_forward =
            validate_page_arguments(RawPageArgs::default(), DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE)
                .unwrap();
        assert_eq!(
            default_forward,
            ValidatedPage {
                direction: PageDirection::Forward,
                limit: DEFAULT_PAGE_SIZE,
                after: None,
                before: None,
            }
        );

        let before_only = validate_page_arguments(
            RawPageArgs::from_i32(None, None, None, Some("b")),
            DEFAULT_PAGE_SIZE,
            MAX_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(
            before_only,
            ValidatedPage {
                direction: PageDirection::Backward,
                limit: DEFAULT_PAGE_SIZE,
                after: None,
                before: Some("b"),
            }
        );
    }

    #[test]
    fn finalize_keyset_page_truncates_reverses_and_computes_flags() {
        let (forward_items, prev, next) =
            finalize_keyset_page(PageDirection::Forward, vec![1, 2, 3], 2, false, false);
        assert_eq!(forward_items, vec![1, 2]);
        assert!(!prev);
        assert!(next);

        let (backward_items, prev, next) =
            finalize_keyset_page(PageDirection::Backward, vec![3, 2, 1], 2, false, true);
        assert_eq!(backward_items, vec![2, 3]);
        assert!(prev);
        assert!(next);
    }

    #[test]
    fn cursor_kind_purposes_are_unique_and_valid() {
        let mut seen = std::collections::HashSet::new();
        for &(name, purpose) in cursor_kind::ALL_PURPOSES {
            assert!(!name.is_empty());
            let slug = purpose
                .strip_prefix("cursor:")
                .expect("purpose must start with cursor:");
            assert!(
                !slug.is_empty()
                    && slug
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "invalid cursor purpose slug for {name}: {purpose}"
            );
            assert!(
                seen.insert(purpose),
                "duplicate cursor purpose `{purpose}` for {name}"
            );
        }
        assert_eq!(cursor_kind::ALL_PURPOSES.len(), 18);
    }
}
